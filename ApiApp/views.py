"""API RESTful del SGR (Evaluación Sumativa 4). Vistas basadas en funciones con @api_view, como en la guía del curso
"Django REST Framework a través de funciones", y documentadas para Swagger con @extend_schema.

Cada recurso tiene dos vistas:
- <recurso>_lista:          GET (listar todos) y POST (crear).
- <recurso>_detalle/<id>:   GET (ver uno), PUT (modificar) y DELETE (eliminar).

Reglas que comparten todas las vistas:
- Autenticación: token JWT (Authorization: Bearer <access>) o la sesión del SGR. Sin ninguna de las dos, 401.
  Se configura en settings.py (REST_FRAMEWORK): no hace falta repetirlo en cada vista.
- Permisos: verificar_permiso() revisa el mismo permiso de Django que pide la pantalla web equivalente (403 si falta).
- Alcance: cada perfil ve solo lo que ve en la web (por ejemplo, el Delegado, solo su delegación). Un registro que
  el usuario no puede ver responde 404, para no revelar que existe.
- Datos sensibles: serializer_para() entrega todos los campos al Administrador y solo los públicos al resto.
- Auditoría: cada creación, modificación y eliminación queda registrada, con canal API.
"""
from django.db.models import ProtectedError
from django.utils import timezone
from drf_spectacular.utils import OpenApiExample, OpenApiResponse, extend_schema, inline_serializer
from rest_framework import serializers, status
from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken

from ApiApp.permisos import denegar, serializer_para, verificar_permiso
from ApiApp.serializers import (AusenciaCompletaSerializer, AusenciaEntradaSerializer, AusenciaPublicaSerializer,
                                DelegacionEntradaSerializer, DelegacionSerializer, UsuarioCompletoSerializer,
                                UsuarioEntradaSerializer, UsuarioPublicoSerializer)
from AuditoriaApp.registro import registrar_auditoria
from IndicadoresApp.forms import AusenciaForm
from IndicadoresApp.models import Ausencia
from IndicadoresApp.views import guardar_ausencia
from UsuarioApp.forms import DelegacionForm, UsuarioCrearForm, UsuarioEditarForm
from UsuarioApp.models import Delegacion, Usuario
from UsuarioApp.views import (cambio_prohibido_a_si_mismo, crear_usuario, guardar_edicion_usuario, resumen_usuario,
                              rol_para_editar, roles_para_editar)


# ---------------------------------------------------------------------------
# Respuestas comunes
# ---------------------------------------------------------------------------
ERROR = inline_serializer('Error', fields={'error': serializers.CharField()})
ERROR_VALIDACION = inline_serializer('ErrorValidacion', fields={'error': serializers.CharField(),
                                                                'detalle': serializers.DictField()})
MENSAJE = inline_serializer('Mensaje', fields={'mensaje': serializers.CharField()})
RESPUESTAS_ERROR = {
    400: OpenApiResponse(ERROR_VALIDACION, description="Datos no válidos (el detalle indica cada campo)."),
    401: OpenApiResponse(ERROR, description="Sin token o con un token vencido."),
    403: OpenApiResponse(ERROR, description="El perfil no tiene permiso para esta operación."),
}
NO_EXISTE = {404: OpenApiResponse(ERROR, description="No existe, o el perfil no puede verlo.")}
EN_USO = {409: OpenApiResponse(ERROR, description="No se puede eliminar: otros registros dependen de él.")}


def errores_formulario(form):
    """400 Bad Request con el error de cada campo, tal como los valida el formulario de la web."""
    detalle = {('general' if campo == '__all__' else campo): errores for campo, errores in form.errors.items()}
    return Response({'error': "Los datos enviados no son válidos.", 'detalle': detalle},
                    status=status.HTTP_400_BAD_REQUEST)


def no_existe(recurso):
    return Response({'error': f"No existe {recurso} con ese id, o su perfil no puede verlo."},
                    status=status.HTTP_404_NOT_FOUND)


def en_uso(mensaje):
    return Response({'error': mensaje}, status=status.HTTP_409_CONFLICT)


def eliminado(mensaje):
    """200 OK con un mensaje (y no 204 sin cuerpo): la pauta pide mensajes descriptivos para quien consume la API."""
    return Response({'mensaje': mensaje}, status=status.HTTP_200_OK)


# ===========================================================================
# MANTENEDOR 1: DELEGACIONES (UsuarioApp)
# ===========================================================================
def delegaciones_visibles(usuario):
    """Admin y Coordinador ven todas; el Delegado, solo la suya (igual que en Administración)."""
    delegaciones = Delegacion.objects.prefetch_related('territorios').order_by('nombre_visible')
    if usuario.es_delegado():
        delegaciones = delegaciones.filter(pk=usuario.delegacion_id)
    return delegaciones


def texto_delegacion(delegacion):
    return f"{delegacion} ({delegacion.ambito}, {delegacion.estado})"


@extend_schema(methods=['GET'], tags=['Delegaciones'], summary="Listar delegaciones",
               description="Delegaciones con sus territorios activos. Permiso: UsuarioApp.view_delegacion "
                           "(Admin, Coordinador y Delegado; el Delegado ve solo la suya).",
               responses={200: DelegacionSerializer(many=True), **RESPUESTAS_ERROR})
@extend_schema(methods=['POST'], tags=['Delegaciones'], summary="Crear una delegación",
               description="Permiso: UsuarioApp.add_delegacion (Admin y Coordinador). El código interno se arma "
                           "solo a partir del nombre (Las Compañías -> LAS_COMPANIAS).",
               request=DelegacionEntradaSerializer,
               responses={201: DelegacionSerializer, **RESPUESTAS_ERROR},
               examples=[OpenApiExample('Crear delegación', request_only=True,
                                        value={'nombre_visible': 'La Florida', 'ambito': 'Urbano', 'estado': 'ACTIVO'})])
@api_view(['GET', 'POST'])
def delegaciones_lista(request):
    if request.method == 'GET':
        denegado = verificar_permiso(request, 'UsuarioApp.view_delegacion', 'Delegaciones')
        if denegado:
            return denegado
        serializer = DelegacionSerializer(delegaciones_visibles(request.user), many=True)
        return Response(serializer.data)

    # POST
    denegado = verificar_permiso(request, 'UsuarioApp.add_delegacion', 'Delegaciones')
    if denegado:
        return denegado
    form = DelegacionForm(data=request.data)
    if not form.is_valid():
        return errores_formulario(form)
    delegacion = form.save()
    registrar_auditoria(request.user, 'CREACION', 'Delegacion', delegacion.pk, '', texto_delegacion(delegacion))
    return Response(DelegacionSerializer(delegacion).data, status=status.HTTP_201_CREATED)


@extend_schema(methods=['GET'], tags=['Delegaciones'], summary="Ver una delegación",
               responses={200: DelegacionSerializer, **RESPUESTAS_ERROR, **NO_EXISTE})
@extend_schema(methods=['PUT'], tags=['Delegaciones'], summary="Modificar una delegación",
               description="Permiso: UsuarioApp.change_delegacion (Admin y Coordinador).",
               request=DelegacionEntradaSerializer,
               responses={200: DelegacionSerializer, **RESPUESTAS_ERROR, **NO_EXISTE},
               examples=[OpenApiExample('Modificar delegación', request_only=True,
                                        value={'nombre_visible': 'Las Compañías', 'ambito': 'Urbano', 'estado': 'ACTIVO'})])
@extend_schema(methods=['DELETE'], tags=['Delegaciones'], summary="Eliminar una delegación",
               description="Permiso: UsuarioApp.delete_delegacion. Si tiene usuarios, territorios, metas u "
                           "organizaciones no se elimina (409): conviene dejarla Inactiva.",
               responses={200: MENSAJE, **RESPUESTAS_ERROR, **NO_EXISTE, **EN_USO})
@api_view(['GET', 'PUT', 'DELETE'])
def delegaciones_detalle(request, pk):
    denegado = verificar_permiso(request, 'UsuarioApp.view_delegacion', 'Delegaciones')
    if denegado:
        return denegado
    delegacion = delegaciones_visibles(request.user).filter(pk=pk).first()
    if delegacion is None:
        return no_existe('una delegación')

    if request.method == 'GET':
        return Response(DelegacionSerializer(delegacion).data)

    if request.method == 'PUT':
        denegado = verificar_permiso(request, 'UsuarioApp.change_delegacion', 'Delegaciones')
        if denegado:
            return denegado
        antes = texto_delegacion(delegacion)
        form = DelegacionForm(data=request.data, instance=delegacion)
        if not form.is_valid():
            return errores_formulario(form)
        delegacion = form.save()
        registrar_auditoria(request.user, 'MODIFICACION', 'Delegacion', delegacion.pk, antes, texto_delegacion(delegacion))
        return Response(DelegacionSerializer(delegacion).data)

    # DELETE
    denegado = verificar_permiso(request, 'UsuarioApp.delete_delegacion', 'Delegaciones')
    if denegado:
        return denegado
    nombre = str(delegacion)
    try:
        delegacion.delete()
    except ProtectedError:
        return en_uso(f"La delegación {nombre} tiene usuarios, territorios, metas u organizaciones. Reasígnelos "
                      "antes de eliminarla, o márquela como Inactiva.")
    registrar_auditoria(request.user, 'ELIMINACION', 'Delegacion', pk, nombre, '')
    return eliminado(f"Delegación {nombre} eliminada.")


# ===========================================================================
# MANTENEDOR 2: USUARIOS / FUNCIONARIOS (UsuarioApp)
# ===========================================================================
@extend_schema(methods=['GET'], tags=['Usuarios'], summary="Listar usuarios",
               description="Permiso: UsuarioApp.view_usuario. El Delegado ve solo a los Funcionarios de su "
                           "delegación. Solo el Administrador recibe RUT, correo y teléfono; nadie recibe la contraseña.",
               responses={200: UsuarioCompletoSerializer(many=True), **RESPUESTAS_ERROR})
@extend_schema(methods=['POST'], tags=['Usuarios'], summary="Crear un usuario",
               description="Permiso: UsuarioApp.add_usuario. Cada perfil asigna solo los roles que le corresponden "
                           "(el Delegado, Funcionarios de su delegación). Con CONTRASENA_TEMPORAL=True el sistema "
                           "genera la contraseña, la entrega una sola vez en la respuesta y el usuario debe cambiarla "
                           "en su primer ingreso.",
               request=UsuarioEntradaSerializer,
               responses={201: UsuarioCompletoSerializer, **RESPUESTAS_ERROR},
               examples=[OpenApiExample('Crear funcionario', request_only=True, value={
                   'rut': '19.876.543-0', 'email': 'nuevo.funcionario@laserena.cl', 'first_name': 'Daniela',
                   'last_name': 'Rojas Pérez', 'telefono': '9 1234 5678', 'rol': 'Funcionario', 'cargo': '',
                   'delegacion': 'LAS_COMPANIAS', 'password1': 'Serena2026!', 'password2': 'Serena2026!'})])
@api_view(['GET', 'POST'])
def usuarios_lista(request):
    if request.method == 'GET':
        denegado = verificar_permiso(request, 'UsuarioApp.view_usuario', 'Usuarios')
        if denegado:
            return denegado
        clase = serializer_para(request.user, UsuarioCompletoSerializer, UsuarioPublicoSerializer)
        return Response(clase(request.user.usuarios_visibles(), many=True).data)

    # POST
    denegado = verificar_permiso(request, 'UsuarioApp.add_usuario', 'Usuarios')
    if denegado:
        return denegado
    if not request.user.puede_gestionar_usuarios():
        return denegar(request, 'Usuarios')
    form = UsuarioCrearForm(data=request.data, roles_permitidos=request.user.roles_asignables())
    if not form.is_valid():
        return errores_formulario(form)
    usuario, clave_temporal, cargo_no_encontrado = crear_usuario(form.cleaned_data, request.user)
    clase = serializer_para(request.user, UsuarioCompletoSerializer, UsuarioPublicoSerializer)
    respuesta = clase(usuario).data
    if clave_temporal:
        # Se entrega una sola vez (igual que en la web): no queda guardada en texto plano en ninguna parte
        respuesta['contrasena_temporal'] = clave_temporal
        respuesta['aviso'] = "Entregue la contraseña temporal al usuario: deberá cambiarla en su primer ingreso."
    if cargo_no_encontrado:
        respuesta['aviso_cargo'] = f"No existe el cargo '{cargo_no_encontrado}': el usuario quedó sin cargo."
    return Response(respuesta, status=status.HTTP_201_CREATED)


@extend_schema(methods=['GET'], tags=['Usuarios'], summary="Ver un usuario",
               responses={200: UsuarioCompletoSerializer, **RESPUESTAS_ERROR, **NO_EXISTE})
@extend_schema(methods=['PUT'], tags=['Usuarios'], summary="Modificar un usuario",
               description="Permiso: UsuarioApp.change_usuario. El Coordinador modifica Delegados y Funcionarios; el "
                           "Delegado, solo a los Funcionarios de su delegación. Nadie puede desactivarse ni cambiarse "
                           "el rol a sí mismo. Si no se envía is_active, el usuario conserva su estado.",
               request=UsuarioEntradaSerializer,
               responses={200: UsuarioCompletoSerializer, **RESPUESTAS_ERROR, **NO_EXISTE},
               examples=[OpenApiExample('Modificar funcionario', request_only=True, value={
                   'email': 'camila.rojas@laserena.cl', 'first_name': 'Camila', 'last_name': 'Rojas Pizarro',
                   'telefono': '9 8765 4321', 'rol': 'Funcionario', 'delegacion': 'LAS_COMPANIAS', 'is_active': True})])
@extend_schema(methods=['DELETE'], tags=['Usuarios'], summary="Eliminar un usuario",
               description="Solo el Administrador, y nunca a sí mismo. Si el usuario tiene actividades u otros "
                           "registros a su nombre no se elimina (409): conviene desactivarlo con PUT (is_active=false).",
               responses={200: MENSAJE, **RESPUESTAS_ERROR, **NO_EXISTE, **EN_USO})
@api_view(['GET', 'PUT', 'DELETE'])
def usuarios_detalle(request, pk):
    denegado = verificar_permiso(request, 'UsuarioApp.view_usuario', 'Usuarios')
    if denegado:
        return denegado
    usuario = request.user.usuarios_visibles().filter(pk=pk).first()
    if usuario is None:
        return no_existe('un usuario')
    clase = serializer_para(request.user, UsuarioCompletoSerializer, UsuarioPublicoSerializer)

    if request.method == 'GET':
        return Response(clase(usuario).data)

    if request.method == 'PUT':
        denegado = verificar_permiso(request, 'UsuarioApp.change_usuario', 'Usuarios')
        if denegado:
            return denegado
        if not request.user.puede_editar_usuario(usuario):
            return denegar(request, 'Usuarios', "Su perfil no puede modificar a este usuario.")
        antes = resumen_usuario(usuario)
        rol_actual = rol_para_editar(usuario)
        datos = request.data.copy()
        datos.setdefault('is_active', usuario.is_active)  # un PUT sin is_active no desactiva al usuario
        form = UsuarioEditarForm(data=datos, instance=usuario,
                                 roles_permitidos=roles_para_editar(request.user, rol_actual))
        if not form.is_valid():
            return errores_formulario(form)
        if cambio_prohibido_a_si_mismo(form, usuario, request.user, rol_actual):
            return Response({'error': "No puede desactivarse ni cambiarse el rol a sí mismo."},
                            status=status.HTTP_400_BAD_REQUEST)
        usuario = guardar_edicion_usuario(form, request.user, rol_actual, antes)
        return Response(clase(usuario).data)

    # DELETE
    denegado = verificar_permiso(request, 'UsuarioApp.delete_usuario', 'Usuarios')
    if denegado:
        return denegado
    if not request.user.puede_eliminar_usuario(usuario):
        return denegar(request, 'Usuarios', "Solo el Administrador elimina usuarios, y nunca a sí mismo.")
    antes = resumen_usuario(usuario)
    nombre = usuario.get_full_name() or usuario.username
    try:
        usuario.delete()
    except ProtectedError:
        return en_uso(f"{nombre} tiene actividades u otros registros a su nombre y no se puede eliminar sin perder "
                      "ese historial. Desactívelo en su lugar (PUT con is_active=false).")
    registrar_auditoria(request.user, 'ELIMINACION', 'Usuario', pk, antes, '')
    return eliminado(f"Usuario {nombre} eliminado.")


# ===========================================================================
# TRANSACCIÓN 1: AUSENCIAS (IndicadoresApp). Relaciona al funcionario, quien registra y el periodo: los días de
# ausencia se descuentan de los días computables y la meta del funcionario se ajusta sola
# ===========================================================================
def ausencias_visibles(usuario):
    """Las de las personas que el usuario puede gestionar (el Delegado, los Funcionarios de su delegación)."""
    return Ausencia.objects.filter(usuario__in=usuario.usuarios_para_ausencias()).select_related(
        'usuario', 'registrado_por').order_by('-desde')


@extend_schema(methods=['GET'], tags=['Ausencias'], summary="Listar ausencias",
               description="Permiso: IndicadoresApp.view_ausencia (Admin, Coordinador y Delegado). La observación "
                           "solo la ve el Administrador.",
               responses={200: AusenciaCompletaSerializer(many=True), **RESPUESTAS_ERROR})
@extend_schema(methods=['POST'], tags=['Ausencias'], summary="Registrar una ausencia",
               description="Permiso: IndicadoresApp.add_ausencia. La persona se indica por su RUT. La meta del "
                           "funcionario se ajusta sola a los días trabajados.",
               request=AusenciaEntradaSerializer, responses={201: AusenciaCompletaSerializer, **RESPUESTAS_ERROR},
               examples=[OpenApiExample('Registrar vacaciones', request_only=True, value={
                   'persona': '55555555-5', 'tipo': 'VACACIONES', 'desde': '2026-12-14', 'hasta': '2026-12-18',
                   'observacion': 'Feriado legal'})])
@api_view(['GET', 'POST'])
def ausencias_lista(request):
    if request.method == 'GET':
        denegado = verificar_permiso(request, 'IndicadoresApp.view_ausencia', 'Ausencias')
        if denegado:
            return denegado
        clase = serializer_para(request.user, AusenciaCompletaSerializer, AusenciaPublicaSerializer)
        return Response(clase(ausencias_visibles(request.user), many=True).data)

    # POST
    denegado = verificar_permiso(request, 'IndicadoresApp.add_ausencia', 'Ausencias')
    if denegado:
        return denegado
    if not request.user.puede_registrar_ausencias():
        return denegar(request, 'Ausencias')
    form = AusenciaForm(data=request.data, registrador=request.user)
    if not form.is_valid():
        return errores_formulario(form)
    ausencia = guardar_ausencia(form, request.user)
    clase = serializer_para(request.user, AusenciaCompletaSerializer, AusenciaPublicaSerializer)
    return Response(clase(ausencia).data, status=status.HTTP_201_CREATED)


@extend_schema(methods=['GET'], tags=['Ausencias'], summary="Ver una ausencia",
               responses={200: AusenciaCompletaSerializer, **RESPUESTAS_ERROR, **NO_EXISTE})
@extend_schema(methods=['PUT'], tags=['Ausencias'], summary="Modificar una ausencia",
               description="Permiso: IndicadoresApp.change_ausencia (Administrador): corrige fechas o tipo de una "
                           "ausencia mal ingresada. Los demás perfiles la eliminan y la registran de nuevo, como en la web.",
               request=AusenciaEntradaSerializer,
               responses={200: AusenciaCompletaSerializer, **RESPUESTAS_ERROR, **NO_EXISTE})
@extend_schema(methods=['DELETE'], tags=['Ausencias'], summary="Eliminar una ausencia",
               description="Permiso: IndicadoresApp.delete_ausencia. Las metas se recalculan solas.",
               responses={200: MENSAJE, **RESPUESTAS_ERROR, **NO_EXISTE})
@api_view(['GET', 'PUT', 'DELETE'])
def ausencias_detalle(request, pk):
    denegado = verificar_permiso(request, 'IndicadoresApp.view_ausencia', 'Ausencias')
    if denegado:
        return denegado
    ausencia = ausencias_visibles(request.user).filter(pk=pk).first()
    if ausencia is None:
        return no_existe('una ausencia')
    clase = serializer_para(request.user, AusenciaCompletaSerializer, AusenciaPublicaSerializer)

    if request.method == 'GET':
        return Response(clase(ausencia).data)

    if request.method == 'PUT':
        denegado = verificar_permiso(request, 'IndicadoresApp.change_ausencia', 'Ausencias')
        if denegado:
            return denegado
        form = AusenciaForm(data=request.data, instance=ausencia, registrador=request.user)
        if not form.is_valid():
            return errores_formulario(form)
        ausencia = guardar_ausencia(form, request.user)
        return Response(clase(ausencia).data)

    # DELETE
    denegado = verificar_permiso(request, 'IndicadoresApp.delete_ausencia', 'Ausencias')
    if denegado:
        return denegado
    descripcion = str(ausencia)
    ausencia.delete()
    registrar_auditoria(request.user, 'ELIMINACION', 'Ausencia', pk, descripcion, '')
    return eliminado("Ausencia eliminada: las metas se recalcularon.")


# ===========================================================================
# TOKENS EMITIDOS (solo el Administrador)
# ===========================================================================
def estado_token(token, ahora):
    if hasattr(token, 'blacklistedtoken'):
        return 'REVOCADO'  # se usó para renovar (rotación) y ya no sirve
    if token.expires_at <= ahora:
        return 'VENCIDO'
    return 'VIGENTE'


@extend_schema(tags=['Tokens'], summary="Listar los tokens emitidos",
               description="Solo el Administrador (permiso token_blacklist.view_outstandingtoken). Muestra cada token "
                           "de renovación (refresh) entregado por /api/token/: a quién, cuándo vence y si está vigente, "
                           "vencido o revocado. El token completo no se muestra: con él, cualquiera podría pedir accesos "
                           "a nombre de esa persona. Sin sesión ni token responde 401.",
               responses={200: inline_serializer('TokenEmitido', fields={
                   'id': serializers.IntegerField(), 'usuario': serializers.CharField(), 'rut': serializers.CharField(),
                   'jti': serializers.CharField(), 'token': serializers.CharField(), 'emitido': serializers.DateTimeField(),
                   'vence': serializers.DateTimeField(), 'estado': serializers.CharField()}, many=True),
                   **RESPUESTAS_ERROR})
@api_view(['GET'])
def tokens_lista(request):
    denegado = verificar_permiso(request, 'token_blacklist.view_outstandingtoken', 'Tokens')
    if denegado:
        return denegado
    ahora = timezone.now()
    tokens = OutstandingToken.objects.select_related('user', 'blacklistedtoken').order_by('-created_at')
    datos = [{
        'id': token.pk,
        'usuario': str(token.user) if token.user else 'Usuario eliminado',
        'rut': token.user.username if token.user else '',
        'jti': token.jti,
        'token': token.token[:16] + '...',
        'emitido': timezone.localtime(token.created_at) if token.created_at else None,
        'vence': timezone.localtime(token.expires_at),
        'estado': estado_token(token, ahora),
    } for token in tokens]
    return Response(datos)
