"""Obtención del token JWT (POST /api/token/).

Extiende la vista de SimpleJWT (TokenObtainPairView) con las mismas protecciones del login web
(UsuarioApp/views.py, iniciar_sesion):
- acepta el RUT con o sin puntos (limpiar_rut);
- límite de intentos: con 5 fallos en 15 minutos el RUT queda bloqueado, también para la API;
- cada fallo queda en la auditoría (LOGIN_FALLIDO), que es lo que cuenta el bloqueo;
- con contraseña temporal sin cambiar, no se entrega token.

La vista arma la respuesta en vez de lanzar excepciones: con ATOMIC_REQUESTS, una excepción deshace la transacción
de la petición y se perdería el registro del intento fallido, y entonces el bloqueo nunca llegaría a activarse.
"""
from django.conf import settings
from drf_spectacular.utils import OpenApiExample, OpenApiResponse, extend_schema
from rest_framework import exceptions, status
from rest_framework.response import Response
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView

from UsuarioApp.funciones import limpiar_rut
from UsuarioApp.models import Usuario
from UsuarioApp.seguridad import minutos_bloqueo_restantes, registrar_bloqueo, registrar_fallo


class TokenSGRSerializer(TokenObtainPairSerializer):
    default_error_messages = {'no_active_account': "RUT o contraseña incorrectos, o la cuenta está desactivada."}


class TokenSGRView(TokenObtainPairView):
    serializer_class = TokenSGRSerializer
    throttle_scope = 'token'  # además del bloqueo por RUT: máximo de solicitudes por minuto desde una misma IP

    def get_view_name(self):
        return "Obtener token JWT"  # título en la API navegable

    @extend_schema(
        tags=['token'], summary="Obtener token de acceso",
        description="Recibe RUT (username) y contraseña. Devuelve dos tokens:\n"
                    "- access: se envía en cada solicitud (Authorization: Bearer <access>) y dura 30 minutos.\n"
                    "- refresh: sirve solo para pedir un access nuevo en /api/token/refresh/ y dura 1 día.\n"
                    "Con 5 intentos fallidos seguidos, el RUT queda bloqueado 15 minutos.",
        request=TokenSGRSerializer,
        responses={200: OpenApiResponse(description="Tokens access y refresh."),
                   401: OpenApiResponse(description="RUT o contraseña incorrectos."),
                   403: OpenApiResponse(description="RUT bloqueado o contraseña temporal sin cambiar."),
                   429: OpenApiResponse(description="Demasiadas solicitudes.")},
        examples=[OpenApiExample('Administrador de prueba', request_only=True,
                                 value={'username': '11111111-1', 'password': 'Serena2026!'})])
    def post(self, request, *args, **kwargs):
        rut = limpiar_rut(str(request.data.get('username', '')))
        usuario = Usuario.objects.filter(username=rut).first()
        bloqueo = minutos_bloqueo_restantes(rut, usuario) if rut else 0
        if bloqueo:
            registrar_bloqueo(request, rut)
            return Response({'error': f"Demasiados intentos fallidos con este RUT. Intente de nuevo en {bloqueo} "
                                      f"minuto(s)."}, status=status.HTTP_403_FORBIDDEN)

        serializer = self.get_serializer(data={'username': rut, 'password': request.data.get('password', '')})
        try:
            valido = serializer.is_valid()
        except exceptions.AuthenticationFailed as error:
            registrar_fallo(request, rut, 'API: contraseña incorrecta o RUT no registrado')
            return Response({'error': str(error.detail)}, status=status.HTTP_401_UNAUTHORIZED)
        if not valido:
            return Response({'error': "Debe enviar username (RUT) y password.", 'detalle': serializer.errors},
                            status=status.HTTP_400_BAD_REQUEST)
        if settings.CONTRASENA_TEMPORAL and serializer.user.debe_cambiar_clave:
            RefreshToken(serializer.validated_data['refresh']).blacklist()  # el token recién creado no queda vigente
            return Response({'error': "Debe cambiar su contraseña temporal en el SGR antes de usar la API."},
                            status=status.HTTP_403_FORBIDDEN)
        return Response(serializer.validated_data, status=status.HTTP_200_OK)
