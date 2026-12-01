from django.contrib import admin
from django.urls import path, include
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView, SpectacularSwaggerView
from rest_framework_simplejwt.views import TokenRefreshView

from ActividadesApp.archivos import archivo_protegido
from ApiApp import views as api_vistas
from ApiApp.autenticacion import TokenSGRView
from UsuarioApp import views as vusuario

urlpatterns = [
    path('admin/', admin.site.urls),
    path('usuarios/', include('UsuarioApp.urls')),
    path('indicadores/', include('IndicadoresApp.urls')),
    path('actividades/', include('ActividadesApp.urls')),
    path('auditoria/', include('AuditoriaApp.urls')),
    path('', vusuario.inicio, name="home"),
    # Fotografías subidas: pasan por Django para revisar la sesión y el permiso (ActividadesApp/archivos.py)
    path('media/<path:ruta>', archivo_protegido, name="archivo_protegido"),

    # ---------------- API RESTful (ApiApp) ----------------
    # Mantenedores de UsuarioApp
    path('api/delegaciones_lista/', api_vistas.delegaciones_lista, name='delegaciones_lista'),
    path('api/delegaciones_detalle/<int:pk>/', api_vistas.delegaciones_detalle, name='delegaciones_detalle'),
    path('api/usuarios_lista/', api_vistas.usuarios_lista, name='usuarios_lista'),
    path('api/usuarios_detalle/<int:pk>/', api_vistas.usuarios_detalle, name='usuarios_detalle'),
    # Mantenedores de ActividadesApp
    path('api/territorios_lista/', api_vistas.territorios_lista, name='territorios_lista'),
    path('api/territorios_detalle/<int:pk>/', api_vistas.territorios_detalle, name='territorios_detalle'),
    path('api/atenciones_lista/', api_vistas.atenciones_lista, name='atenciones_lista'),
    path('api/atenciones_detalle/<int:pk>/', api_vistas.atenciones_detalle, name='atenciones_detalle'),
    # Transacciones
    path('api/ausencias_lista/', api_vistas.ausencias_lista, name='ausencias_lista'),
    path('api/ausencias_detalle/<int:pk>/', api_vistas.ausencias_detalle, name='ausencias_detalle'),
    path('api/actividades_lista/', api_vistas.actividades_lista, name='actividades_lista'),
    path('api/actividades_detalle/<int:pk>/', api_vistas.actividades_detalle, name='actividades_detalle'),
    # Tokens emitidos (solo el Administrador)
    path('api/tokens_lista/', api_vistas.tokens_lista, name='tokens_lista'),

    # Rutas para autenticación JWT
    path('api/token/', TokenSGRView.as_view(), name='token_obtener'),
    path('api/token/refresh/', TokenRefreshView.as_view(), name='token_renovar'),

    # Rutas para la documentación de la API
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
    path('api/swagger/', SpectacularSwaggerView.as_view(url_name='schema'), name='swagger-ui'),
    path('api/redoc/', SpectacularRedocView.as_view(url_name='schema'), name='redoc'),
]
