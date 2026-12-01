"""Serializers de la API: convierten los modelos del SGR en JSON y describen en Swagger los datos que recibe cada
endpoint.

Protección de datos sensibles (pauta, punto 5): cada recurso con datos personales tiene dos serializers.
- Completo: lo recibe solo el Administrador (todos los campos, nunca la contraseña).
- Público: el resto de los perfiles (Coordinador, Delegado y Funcionario). Sin correo, teléfono, RUT ni observaciones.
La vista elige cuál usar con serializer_para() (ApiApp/permisos.py).

Validación: donde la web ya tenía un formulario con las reglas de la Municipalidad (usuarios, delegaciones y
ausencias), la API usa ese mismo formulario, así web y API aplican exactamente las mismas reglas.
Los serializers de "Entrada" de esos recursos solo describen en Swagger qué datos se envían.
"""
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from IndicadoresApp.models import Ausencia
from UsuarioApp.models import Delegacion, Usuario


# ---------------------------------------------------------------------------
# Mantenedor 1: Delegaciones (UsuarioApp)
# ---------------------------------------------------------------------------
class DelegacionSerializer(serializers.ModelSerializer):
    territorios = serializers.SerializerMethodField(help_text="Territorios activos de la delegación.")

    class Meta:
        model = Delegacion
        fields = ['id', 'nombre', 'nombre_visible', 'ambito', 'estado', 'territorios']

    @extend_schema_field(serializers.ListField(child=serializers.CharField()))
    def get_territorios(self, delegacion):
        return [territorio.nombre for territorio in delegacion.territorios.all() if territorio.estado == 'ACTIVO']


class DelegacionEntradaSerializer(serializers.Serializer):
    """Datos que se envían para crear o modificar una delegación (los valida DelegacionForm)."""
    nombre_visible = serializers.CharField(max_length=100, help_text="Nombre de la delegación. El código interno se arma solo.")
    ambito = serializers.CharField(required=False, help_text="Urbano o Rural.")
    estado = serializers.CharField(help_text="ACTIVO o INACTIVO.")


# ---------------------------------------------------------------------------
# Mantenedor 2: Usuarios / Funcionarios (UsuarioApp)
# ---------------------------------------------------------------------------
class UsuarioPublicoSerializer(serializers.ModelSerializer):
    """Campos públicos: lo necesario para la operación (quién es, su perfil y dónde trabaja)."""
    rol = serializers.CharField(read_only=True, help_text="Perfil del usuario: Admin, Coordinador, Delegado o Funcionario.")
    cargo = serializers.StringRelatedField()
    delegacion = serializers.StringRelatedField()
    territorio = serializers.StringRelatedField()

    class Meta:
        model = Usuario
        fields = ['id', 'first_name', 'last_name', 'rol', 'cargo', 'delegacion', 'territorio', 'is_active']


class UsuarioCompletoSerializer(serializers.ModelSerializer):
    """Solo el Administrador: agrega RUT, correo, teléfono y datos de la cuenta. La contraseña no se entrega nunca
    (en la base solo existe su resumen PBKDF2, y ni eso sale por la API)."""
    rut = serializers.CharField(source='username', read_only=True)
    rol = serializers.CharField(read_only=True)
    cargo = serializers.StringRelatedField()
    delegacion = serializers.StringRelatedField()
    territorio = serializers.StringRelatedField()

    class Meta:
        model = Usuario
        fields = ['id', 'rut', 'first_name', 'last_name', 'email', 'telefono', 'rol', 'cargo', 'delegacion',
                  'territorio', 'is_active', 'debe_cambiar_clave', 'date_joined', 'last_login']


class UsuarioEntradaSerializer(serializers.Serializer):
    """Datos para crear (POST) o modificar (PUT) un usuario (los validan UsuarioCrearForm y UsuarioEditarForm)."""
    rut = serializers.CharField(required=False, help_text="Solo al crear. Con o sin puntos: 12.345.678-5.")
    email = serializers.EmailField()
    first_name = serializers.CharField(help_text="Nombres.")
    last_name = serializers.CharField(help_text="Apellidos.")
    telefono = serializers.CharField(required=False, help_text="Opcional. Teléfono chileno de 9 dígitos.")
    rol = serializers.CharField(help_text="Admin, Coordinador, Delegado o Funcionario (según lo que pueda asignar quien registra).")
    cargo = serializers.CharField(required=False, help_text="Código o nombre del cargo. Al modificar, el id del cargo.")
    delegacion = serializers.CharField(help_text="Código de la delegación (por ejemplo LAS_COMPANIAS) o GENERAL.")
    territorio = serializers.IntegerField(required=False, help_text="Id del territorio (solo Funcionarios).")
    is_active = serializers.BooleanField(required=False, help_text="Solo al modificar.")
    password1 = serializers.CharField(required=False, write_only=True,
                                      help_text="Solo al crear y con CONTRASENA_TEMPORAL apagada.")
    password2 = serializers.CharField(required=False, write_only=True, help_text="Confirmación de la contraseña.")


# ---------------------------------------------------------------------------
# Transacción 1: Ausencias (IndicadoresApp). Ajustan la meta del funcionario según los días trabajados
# ---------------------------------------------------------------------------
class AusenciaPublicaSerializer(serializers.ModelSerializer):
    """Sin la observación: puede contener motivos personales (por ejemplo, de una licencia)."""
    usuario = serializers.StringRelatedField()
    tipo_texto = serializers.CharField(source='get_tipo_display', read_only=True)
    dias = serializers.IntegerField(read_only=True, help_text="Días corridos de la ausencia.")

    class Meta:
        model = Ausencia
        fields = ['id', 'usuario', 'tipo', 'tipo_texto', 'desde', 'hasta', 'dias']


class AusenciaCompletaSerializer(AusenciaPublicaSerializer):
    usuario_id = serializers.IntegerField(read_only=True)
    registrado_por = serializers.StringRelatedField()

    class Meta:
        model = Ausencia
        fields = ['id', 'usuario', 'usuario_id', 'tipo', 'tipo_texto', 'desde', 'hasta', 'dias', 'observacion',
                  'registrado_por', 'fecha_registro']


class AusenciaEntradaSerializer(serializers.Serializer):
    """Datos para registrar o modificar una ausencia (los valida AusenciaForm)."""
    persona = serializers.CharField(help_text="RUT (o nombre completo) del funcionario o delegado.")
    tipo = serializers.CharField(help_text="VACACIONES, ADMINISTRATIVO o LICENCIA.")
    desde = serializers.DateField(help_text="Primer día de la ausencia (AAAA-MM-DD).")
    hasta = serializers.DateField(help_text="Último día de la ausencia (AAAA-MM-DD).")
    observacion = serializers.CharField(required=False, help_text="Opcional.")
