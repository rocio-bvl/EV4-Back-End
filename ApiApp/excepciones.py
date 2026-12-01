"""Manejo de errores de la API (pauta, punto 4): toda respuesta de error es JSON, en español y con el código HTTP
que corresponde. Se activa en settings.py con REST_FRAMEWORK['EXCEPTION_HANDLER'].

Formato de todos los errores:   {"error": "mensaje para quien consume la API", "detalle": {...opcional...}}
"""
import logging

from rest_framework import exceptions, status
from rest_framework.response import Response
from rest_framework.views import exception_handler, set_rollback

logger = logging.getLogger(__name__)

MENSAJES = {
    status.HTTP_401_UNAUTHORIZED: "Debe autenticarse: envíe un token de acceso válido (Authorization: Bearer <token>).",
    status.HTTP_403_FORBIDDEN: "No tiene permiso para realizar esta operación.",
    status.HTTP_404_NOT_FOUND: "El recurso solicitado no existe.",
    status.HTTP_405_METHOD_NOT_ALLOWED: "Método HTTP no permitido en este endpoint.",
    status.HTTP_429_TOO_MANY_REQUESTS: "Demasiadas solicitudes. Espere un momento e intente de nuevo.",
}


def manejar_excepcion(exc, context):
    respuesta = exception_handler(exc, context)  # el manejador de DRF arma el código HTTP correcto
    if respuesta is None:
        # Error no previsto (500): se registra en el log del servidor, pero al cliente no se le muestra el detalle
        # técnico (traceback, consultas SQL), que revelaría cómo está hecho el sistema (OWASP A05)
        logger.exception("Error no controlado en la API", exc_info=exc)
        set_rollback()  # ATOMIC_REQUESTS: lo que alcanzó a guardarse en esta petición se deshace
        return Response({'error': "Error interno del servidor. El problema quedó registrado; intente más tarde."},
                        status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    if isinstance(exc, exceptions.ValidationError):
        respuesta.data = {'error': "Los datos enviados no son válidos.", 'detalle': respuesta.data}
        return respuesta

    datos = respuesta.data if isinstance(respuesta.data, dict) else {}
    detalle = datos.get('detail')
    mensaje = MENSAJES.get(respuesta.status_code, str(detalle or "Error en la solicitud."))
    if datos.get('code') == 'token_not_valid':
        mensaje = "El token no es válido o ya venció. Solicite uno nuevo en /api/token/ o renuévelo en /api/token/refresh/."
    elif isinstance(exc, (exceptions.AuthenticationFailed, exceptions.PermissionDenied)) and detalle and \
            str(detalle) not in (exceptions.AuthenticationFailed.default_detail, exceptions.PermissionDenied.default_detail):
        mensaje = str(detalle)  # mensaje propio: credenciales incorrectas, RUT bloqueado, contraseña temporal...
    respuesta.data = {'error': mensaje}
    return respuesta
