"""Serializers de la API: convierten los modelos del SGR en JSON y describen en Swagger los datos que recibe cada
endpoint.

Protección de datos sensibles (pauta, punto 5): cada recurso con datos personales tiene dos serializers.
- Completo: lo recibe solo el Administrador (todos los campos, nunca la contraseña).
- Público: el resto de los perfiles (Coordinador, Delegado y Funcionario). Sin correo, teléfono, RUT ni observaciones.
La vista elige cuál usar con serializer_para() (ApiApp/permisos.py).

Validación: donde la web ya tenía un formulario con las reglas de la Municipalidad (usuarios, delegaciones,
atenciones, ausencias y actividades), la API usa ese mismo formulario, así web y API aplican exactamente las mismas reglas.
Los serializers de "Entrada" de esos recursos solo describen en Swagger qué datos se envían. Territorios no
tenía formulario propio: ahí el serializer valida (is_valid), como en la guía del curso.
"""
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from ActividadesApp.models import Actividad, AtencionSocial, Territorio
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
# Mantenedor 3: Territorios (ActividadesApp). Sin formulario propio en la web: valida el serializer
# ---------------------------------------------------------------------------
class TerritorioSerializer(serializers.ModelSerializer):
    delegacion_nombre = serializers.StringRelatedField(source='delegacion', read_only=True)

    class Meta:
        model = Territorio
        fields = ['id', 'nombre', 'delegacion', 'delegacion_nombre', 'estado']
        validators = []  # el nombre repetido lo revisa validate(), con un mensaje claro en el campo nombre
        extra_kwargs = {
            'nombre': {'help_text': "Nombre del territorio o sector."},
            'delegacion': {'help_text': "Id de la delegación a la que pertenece."},
            'estado': {'help_text': "ACTIVO o INACTIVO."},
        }

    def validate_nombre(self, nombre):
        nombre = nombre.strip()
        if not nombre:
            raise serializers.ValidationError("Escriba el nombre del territorio.")
        return nombre

    def validate(self, datos):
        """Un territorio no se repite dentro de la misma delegación (restricción territorio_unico_por_delegacion)."""
        nombre = datos.get('nombre', getattr(self.instance, 'nombre', None))
        delegacion = datos.get('delegacion', getattr(self.instance, 'delegacion', None))
        repetidos = Territorio.objects.filter(nombre__iexact=nombre, delegacion=delegacion)
        if self.instance is not None:
            repetidos = repetidos.exclude(pk=self.instance.pk)
        if repetidos.exists():
            raise serializers.ValidationError({'nombre': "Esa delegación ya tiene un territorio con ese nombre."})
        if delegacion is None:
            raise serializers.ValidationError({'delegacion': "Indique la delegación del territorio."})
        return datos


# ---------------------------------------------------------------------------
# Mantenedor 4: Registro de Atenciones / Gestión Social (ActividadesApp)
# ---------------------------------------------------------------------------
class AtencionPublicaSerializer(serializers.ModelSerializer):
    """Sin RUT ni teléfono de la persona atendida."""
    codigo = serializers.CharField(read_only=True, help_text="Código de la atención (SOC + id).")
    estado = serializers.CharField(read_only=True, help_text="PENDIENTE, EN_PROCESO o ATENDIDA (según sus actividades).")
    tipo_atencion = serializers.StringRelatedField()
    subtipo_atencion = serializers.StringRelatedField()
    usuario = serializers.StringRelatedField(help_text="Quién la registró.")
    solicitante = serializers.SerializerMethodField(help_text="Nombre de la persona atendida.")
    gestiones = serializers.IntegerField(source='cantidad_gestiones', read_only=True,
                                         help_text="Actividades vinculadas (máximo 3).")

    class Meta:
        model = AtencionSocial
        fields = ['id', 'codigo', 'fecha', 'solicitante', 'tipo_atencion', 'subtipo_atencion', 'detalle_solicitud',
                  'accion_pendiente', 'requiere_visita', 'usuario', 'estado', 'gestiones']

    @extend_schema_field(serializers.CharField())
    def get_solicitante(self, atencion):
        return atencion.solicitante.nombre


class AtencionCompletaSerializer(AtencionPublicaSerializer):
    solicitante = serializers.SerializerMethodField(help_text="Persona atendida con su RUT y teléfono.")

    @extend_schema_field(serializers.DictField(help_text="rut, nombre y telefono"))
    def get_solicitante(self, atencion):
        return {'rut': atencion.solicitante.rut, 'nombre': atencion.solicitante.nombre,
                'telefono': atencion.solicitante.telefono}


class AtencionEntradaSerializer(serializers.Serializer):
    """Datos para registrar (POST) o modificar (PUT) una atención (los valida AtencionForm, el mismo de la web)."""
    rut_solicitante = serializers.CharField(help_text="RUT de la persona atendida.")
    nombre_solicitante = serializers.CharField(required=False, help_text="Obligatorio si el RUT no está registrado.")
    telefono_solicitante = serializers.CharField(required=False, help_text="Obligatorio si el RUT no está registrado.")
    agregar_solicitante = serializers.BooleanField(required=False, help_text="true para registrar a una persona nueva.")
    tipo_atencion = serializers.IntegerField(help_text="Id del tipo de atención (catálogo TIPO_ATENCION).")
    subtipo_atencion = serializers.IntegerField(required=False, help_text="Id del subtipo (debe ser del tipo elegido).")
    detalle_solicitud = serializers.CharField(help_text="Qué solicita la persona.")
    accion_pendiente = serializers.CharField(required=False, help_text="Lo que queda por hacer para atenderla.")
    requiere_visita = serializers.BooleanField(required=False, help_text="true si requiere visita domiciliaria.")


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


# ---------------------------------------------------------------------------
# Transacción 2: Actividades (ActividadesApp). Relaciona usuario, territorio, ítem, solicitante y periodo
# ---------------------------------------------------------------------------
class ActividadPublicaSerializer(serializers.ModelSerializer):
    """Sin RUT ni teléfono de la persona atendida."""
    folio = serializers.CharField(read_only=True)
    estado_texto = serializers.CharField(source='get_estado_display', read_only=True)
    item = serializers.StringRelatedField()
    territorio = serializers.StringRelatedField()
    usuario = serializers.StringRelatedField(help_text="Quién la registró.")
    encargado = serializers.StringRelatedField()
    solicitante = serializers.SerializerMethodField(help_text="Nombre de la persona atendida.")

    class Meta:
        model = Actividad
        fields = ['id', 'folio', 'fecha', 'fecha_realizacion', 'solicitud_problema', 'accion', 'item', 'territorio',
                  'usuario', 'encargado', 'solicitante', 'depende_externos', 'estado', 'estado_texto', 'es_gestion']

    @extend_schema_field(serializers.CharField(allow_null=True))
    def get_solicitante(self, actividad):
        return actividad.solicitante.nombre if actividad.solicitante else None


class ActividadCompletaSerializer(ActividadPublicaSerializer):
    solicitante = serializers.SerializerMethodField(help_text="Persona atendida con su RUT y teléfono.")

    @extend_schema_field(serializers.DictField(allow_null=True, help_text="rut, nombre y telefono"))
    def get_solicitante(self, actividad):
        if actividad.solicitante is None:
            return None
        return {'rut': actividad.solicitante.rut, 'nombre': actividad.solicitante.nombre,
                'telefono': actividad.solicitante.telefono}


class ActividadEntradaSerializer(serializers.Serializer):
    """Datos para registrar (POST) o modificar (PUT) una actividad (los valida ActividadForm, el mismo de la web)."""
    solicitud_problema = serializers.CharField(help_text="Descripción de la actividad, solicitud o problema.")
    accion = serializers.CharField(help_text="Acción realizada o comprometida.")
    item = serializers.IntegerField(help_text="Id del ítem de gestión (catálogo ITEM_GESTION).")
    territorio = serializers.IntegerField(help_text="Id del territorio (de la delegación de quien registra).")
    fecha_realizacion = serializers.DateField(required=False, help_text=(
        "Hoy o antes: realizada, pasa a validación. Después de hoy: compromiso. En el Tubo es opcional."))
    tubo = serializers.BooleanField(required=False, help_text="Solo al crear: true si depende de factores externos (Tubo de Trabajo).")
    comentario = serializers.CharField(required=False, help_text="Descripción de la fotografía (la foto se sube desde la web).")
    encargado = serializers.IntegerField(required=False, help_text="Id del funcionario encargado. Vacío: quien registra.")
    solicitud = serializers.IntegerField(required=False, help_text="Id de la solicitud social que atiende (opcional).")
    rut_solicitante = serializers.CharField(help_text="RUT de la persona atendida.")
    nombre_solicitante = serializers.CharField(required=False, help_text="Obligatorio si el RUT no está registrado.")
    telefono_solicitante = serializers.CharField(required=False, help_text="Obligatorio si el RUT no está registrado.")
    agregar_solicitante = serializers.BooleanField(required=False, help_text="true para registrar a una persona nueva.")
