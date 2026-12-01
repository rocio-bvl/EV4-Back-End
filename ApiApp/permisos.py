"""Control de acceso de la API.

Es el mismo control que la web, con distinto "portero":
- La web usa el decorador @permiso_requerido (UsuarioApp/funciones.py): sin permiso REDIRIGE a Mi Gestión.
- La API usa verificar_permiso(): sin permiso RESPONDE 403 en JSON, porque quien la consume es un programa.
Los dos revisan los mismos permisos de Django que tienen los grupos (UsuarioApp/choices.py, PERMISOS_POR_GRUPO)
y los dos dejan el intento en la auditoría como ACCESO_DENEGADO.
"""
from django.conf import settings
from rest_framework import permissions, status
from rest_framework.response import Response

from AuditoriaApp.registro import registrar_auditoria


class ClaveAlDia(permissions.BasePermission):
    """Con contraseña temporal (CONTRASENA_TEMPORAL=True), quien no la ha cambiado no usa la API. En la web lo hace
    CambioClaveObligatorioMiddleware, pero ese middleware corre antes de que la API lea el token: por eso la API
    necesita su propia revisión. Va en DEFAULT_PERMISSION_CLASSES (settings.py), así protege todos los endpoints."""
    message = "Debe cambiar su contraseña temporal en el SGR antes de usar la API."

    def has_permission(self, request, view):
        usuario = request.user
        if settings.CONTRASENA_TEMPORAL and usuario and usuario.is_authenticated and usuario.debe_cambiar_clave:
            return False
        return True


def verificar_permiso(request, permiso, recurso):
    """Devuelve None si el usuario tiene el permiso de Django; si no, una respuesta 403 y el intento en la
    auditoría. Uso en cada vista:  denegado = verificar_permiso(...); if denegado: return denegado"""
    if request.user.has_perm(permiso):
        return None
    return denegar(request, recurso)


def denegar(request, recurso, mensaje=None):
    """403 Forbidden con un mensaje claro, y el intento queda en la auditoría (igual que acceso_denegado en la web)."""
    registrar_auditoria(request.user, 'ACCESO_DENEGADO', 'API', request.path[:50], '', f"{request.method} {recurso}")
    return Response({'error': mensaje or f"No tiene permiso para esta operación sobre {recurso}."},
                    status=status.HTTP_403_FORBIDDEN)


def serializer_para(usuario, completo, publico):
    """Protección de datos sensibles: el Administrador recibe todos los campos; el resto, solo los públicos."""
    return completo if usuario.es_administrador() else publico
