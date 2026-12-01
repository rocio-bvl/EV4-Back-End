"""Pruebas de la API RESTful (Evaluación Sumativa 4): JWT, permisos por perfil, datos sensibles, respuestas JSON,
los cuatro mantenedores y las dos transacciones. Se ejecutan con: python manage.py test ApiApp"""
from datetime import timedelta

from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from ActividadesApp.models import Actividad, AtencionSocial, Evidencia, Territorio
from ActividadesApp.tests import BaseActividades
from AuditoriaApp.models import Auditoria
from IndicadoresApp.models import Ausencia
from UsuarioApp.models import Catalogo, Delegacion, Usuario
from UsuarioApp.tests import CLAVE


@override_settings(CONTRASENA_TEMPORAL=False)
class BaseApi(BaseActividades):
    """Usuarios de BaseActividades: func y companero (Funcionarios de Las Compañías), otro (Funcionario de Rural),
    delegado (Las Compañías), delegado_rural, coordinador y admin."""

    def setUp(self):
        super().setUp()
        cache.clear()  # el límite de solicitudes al token se guarda en la caché
        self.api = APIClient()

    def token(self, rut, clave=CLAVE):
        return self.api.post(reverse('token_obtener'), {'username': rut, 'password': clave}, format='json')

    def como(self, rut):
        """Autentica las siguientes solicitudes con el token access del usuario (Authorization: Bearer ...)."""
        access = self.token(rut).json()['access']
        self.api.credentials(HTTP_AUTHORIZATION=f'Bearer {access}')
        return self.api

    def get(self, nombre, pk=None):
        return self.api.get(reverse(nombre, args=[pk] if pk else None))

    def enviar(self, metodo, nombre, datos=None, pk=None):
        url = reverse(nombre, args=[pk] if pk else None)
        return getattr(self.api, metodo)(url, datos or {}, format='json')


# ---------------------------------------------------------------------------
# JWT: obtener, usar y renovar el token
# ---------------------------------------------------------------------------
class TokenJWTTest(BaseApi):
    def test_entrega_access_y_refresh(self):
        respuesta = self.token('11111111-1')
        self.assertEqual(respuesta.status_code, 200)
        self.assertIn('access', respuesta.json())
        self.assertIn('refresh', respuesta.json())

    def test_acepta_el_rut_con_puntos(self):
        self.assertEqual(self.token('11.111.111-1').status_code, 200)

    def test_credenciales_incorrectas_401_y_quedan_en_la_auditoria(self):
        respuesta = self.token('55555555-5', 'mala')
        self.assertEqual(respuesta.status_code, 401)
        self.assertIn('incorrectos', respuesta.json()['error'])
        fallo = Auditoria.objects.get(evento='LOGIN_FALLIDO')
        self.assertEqual((fallo.id_entidad, fallo.canal), ('55555555-5', 'API'))

    def test_cinco_fallos_bloquean_el_rut_tambien_en_la_api(self):
        for _ in range(5):
            self.token('55555555-5', 'mala')
        respuesta = self.token('55555555-5')  # aunque ahora la clave sea correcta
        self.assertEqual(respuesta.status_code, 403)
        self.assertIn('Demasiados intentos', respuesta.json()['error'])

    def test_cuenta_desactivada_no_recibe_token(self):
        Usuario.objects.filter(username='55555555-5').update(is_active=False)
        self.assertEqual(self.token('55555555-5').status_code, 401)

    def test_sin_token_responde_401_en_json(self):
        for nombre in ['delegaciones_lista', 'usuarios_lista', 'territorios_lista', 'atenciones_lista',
                       'ausencias_lista', 'actividades_lista', 'tokens_lista']:
            respuesta = self.get(nombre)
            self.assertEqual(respuesta.status_code, 401, nombre)
            self.assertIn('Debe autenticarse', respuesta.json()['error'])

    def test_token_falso_responde_401(self):
        self.api.credentials(HTTP_AUTHORIZATION='Bearer esto-no-es-un-token')
        respuesta = self.get('delegaciones_lista')
        self.assertEqual(respuesta.status_code, 401)
        self.assertIn('no es válido', respuesta.json()['error'])

    def test_con_token_valido_se_accede(self):
        self.como('11111111-1')
        self.assertEqual(self.get('delegaciones_lista').status_code, 200)

    def test_refresh_entrega_un_access_nuevo_y_el_refresh_usado_queda_revocado(self):
        refresh = self.token('11111111-1').json()['refresh']
        renovado = self.api.post(reverse('token_renovar'), {'refresh': refresh}, format='json')
        self.assertEqual(renovado.status_code, 200)
        self.assertIn('access', renovado.json())
        # Rotación: el refresh anterior ya no sirve
        repetido = self.api.post(reverse('token_renovar'), {'refresh': refresh}, format='json')
        self.assertEqual(repetido.status_code, 401)

    def test_la_sesion_del_sgr_tambien_entra_a_la_api_navegable(self):
        self.api.login(username='11111111-1', password=CLAVE)
        self.assertEqual(self.api.get(reverse('delegaciones_lista'), HTTP_ACCEPT='text/html').status_code, 200)

    @override_settings(CONTRASENA_TEMPORAL=True)
    def test_contrasena_temporal_sin_cambiar_no_recibe_token_ni_usa_la_api(self):
        Usuario.objects.filter(username='55555555-5').update(debe_cambiar_clave=True)
        self.assertEqual(self.token('55555555-5').status_code, 403)
        self.api.force_authenticate(Usuario.objects.get(username='55555555-5'))
        respuesta = self.get('actividades_lista')
        self.assertEqual(respuesta.status_code, 403)
        self.assertIn('contraseña temporal', respuesta.json()['error'])

    def test_swagger_y_esquema_se_abren_sin_sesion(self):
        self.assertEqual(self.api.get(reverse('swagger-ui')).status_code, 200)
        self.assertEqual(self.api.get(reverse('schema')).status_code, 200)

    def test_metodo_no_permitido_responde_405_en_json(self):
        self.como('11111111-1')
        respuesta = self.enviar('delete', 'delegaciones_lista')
        self.assertEqual(respuesta.status_code, 405)
        self.assertIn('no permitido', respuesta.json()['error'])


# ---------------------------------------------------------------------------
# Tokens emitidos
# ---------------------------------------------------------------------------
class TokensListaTest(BaseApi):
    def test_el_administrador_ve_todos_los_tokens_sin_el_valor_completo(self):
        self.token('55555555-5')
        self.como('11111111-1')
        respuesta = self.get('tokens_lista')
        self.assertEqual(respuesta.status_code, 200)
        ruts = [fila['rut'] for fila in respuesta.json()]
        self.assertIn('55555555-5', ruts)
        self.assertIn('11111111-1', ruts)
        fila = respuesta.json()[0]
        self.assertTrue(fila['token'].endswith('...'))
        self.assertEqual(fila['estado'], 'VIGENTE')

    def test_refresh_rotado_aparece_revocado(self):
        refresh = self.token('55555555-5').json()['refresh']
        self.api.post(reverse('token_renovar'), {'refresh': refresh}, format='json')
        self.como('11111111-1')
        estados = {fila['estado'] for fila in self.get('tokens_lista').json() if fila['rut'] == '55555555-5'}
        self.assertIn('REVOCADO', estados)

    def test_otro_perfil_no_ve_los_tokens(self):
        self.como('22222222-2')
        self.assertEqual(self.get('tokens_lista').status_code, 403)


# ---------------------------------------------------------------------------
# Mantenedor 1: Delegaciones
# ---------------------------------------------------------------------------
class DelegacionesApiTest(BaseApi):
    def test_get_lista_y_get_con_id(self):
        self.como('11111111-1')
        self.assertEqual(len(self.get('delegaciones_lista').json()), 2)
        respuesta = self.get('delegaciones_detalle', self.datos['delegacion'].pk)
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.json()['nombre'], 'LAS_COMPANIAS')
        self.assertIn('Sector Alto', respuesta.json()['territorios'])

    def test_id_inexistente_404(self):
        self.como('11111111-1')
        respuesta = self.get('delegaciones_detalle', 9999)
        self.assertEqual(respuesta.status_code, 404)
        self.assertIn('No existe', respuesta.json()['error'])

    def test_el_delegado_ve_solo_su_delegacion(self):
        self.como('33333333-3')
        self.assertEqual([d['nombre'] for d in self.get('delegaciones_lista').json()], ['LAS_COMPANIAS'])
        self.assertEqual(self.get('delegaciones_detalle', self.rural.pk).status_code, 404)

    def test_funcionario_403_y_queda_en_la_auditoria(self):
        self.como('55555555-5')
        respuesta = self.get('delegaciones_lista')
        self.assertEqual(respuesta.status_code, 403)
        denegado = Auditoria.objects.filter(evento='ACCESO_DENEGADO').latest('fecha')
        self.assertEqual(denegado.canal, 'API')

    def test_coordinador_crea_modifica_y_elimina(self):
        self.como('22222222-2')
        creada = self.enviar('post', 'delegaciones_lista', {'nombre_visible': 'La Florida', 'ambito': 'Urbano', 'estado': 'ACTIVO'})
        self.assertEqual(creada.status_code, 201)
        self.assertEqual(creada.json()['nombre'], 'LA_FLORIDA')
        pk = creada.json()['id']
        modificada = self.enviar('put', 'delegaciones_detalle', {'nombre_visible': 'La Florida', 'ambito': 'Urbano', 'estado': 'INACTIVO'}, pk)
        self.assertEqual(modificada.json()['estado'], 'INACTIVO')
        self.assertEqual(self.enviar('delete', 'delegaciones_detalle', pk=pk).status_code, 200)
        self.assertFalse(Delegacion.objects.filter(pk=pk).exists())
        eventos = list(Auditoria.objects.filter(entidad='Delegacion').values_list('evento', 'canal'))
        self.assertIn(('CREACION', 'API'), eventos)
        self.assertIn(('ELIMINACION', 'API'), eventos)

    def test_nombre_repetido_400_con_detalle(self):
        self.como('22222222-2')
        respuesta = self.enviar('post', 'delegaciones_lista', {'nombre_visible': 'Las Compañías', 'estado': 'ACTIVO'})
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn('nombre_visible', respuesta.json()['detalle'])

    def test_con_usuarios_no_se_elimina_409(self):
        self.como('11111111-1')
        respuesta = self.enviar('delete', 'delegaciones_detalle', pk=self.datos['delegacion'].pk)
        self.assertEqual(respuesta.status_code, 409)

    def test_delegado_no_crea_delegaciones(self):
        self.como('33333333-3')
        self.assertEqual(self.enviar('post', 'delegaciones_lista', {'nombre_visible': 'X', 'estado': 'ACTIVO'}).status_code, 403)


# ---------------------------------------------------------------------------
# Mantenedor 2: Usuarios / Funcionarios
# ---------------------------------------------------------------------------
class UsuariosApiTest(BaseApi):
    def test_el_administrador_ve_datos_sensibles_y_nadie_la_contrasena(self):
        self.como('11111111-1')
        fila = self.get('usuarios_detalle', self.func.pk).json()
        self.assertEqual(fila['rut'], '55555555-5')
        self.assertIn('email', fila)
        self.assertIn('telefono', fila)
        self.assertNotIn('password', fila)

    def test_el_resto_ve_solo_campos_publicos(self):
        self.como('33333333-3')
        fila = self.get('usuarios_detalle', self.func.pk).json()
        for campo in ['email', 'telefono', 'rut', 'password', 'username']:
            self.assertNotIn(campo, fila)
        self.assertEqual(fila['rol'], 'Funcionario')

    def test_el_delegado_lista_solo_funcionarios_de_su_delegacion(self):
        self.como('33333333-3')
        ids = {fila['id'] for fila in self.get('usuarios_lista').json()}
        self.assertEqual(ids, {self.func.pk, self.companero.pk})
        self.assertEqual(self.get('usuarios_detalle', self.otro.pk).status_code, 404)

    def test_funcionario_no_lista_usuarios(self):
        self.como('55555555-5')
        self.assertEqual(self.get('usuarios_lista').status_code, 403)

    def test_crear_funcionario(self):
        self.como('11111111-1')
        respuesta = self.enviar('post', 'usuarios_lista', {
            'rut': '19.876.543-0', 'email': 'daniela@laserena.cl', 'first_name': 'Daniela', 'last_name': 'Rojas',
            'rol': 'Funcionario', 'delegacion': 'LAS_COMPANIAS', 'password1': CLAVE, 'password2': CLAVE})
        self.assertEqual(respuesta.status_code, 201, respuesta.json())
        nuevo = Usuario.objects.get(username='19876543-0')
        self.assertEqual(nuevo.rol(), 'Funcionario')
        self.assertTrue(nuevo.check_password(CLAVE))
        self.assertNotIn('password1', respuesta.json())

    @override_settings(CONTRASENA_TEMPORAL=True)
    def test_con_contrasena_temporal_la_entrega_una_vez(self):
        self.como('11111111-1')
        respuesta = self.enviar('post', 'usuarios_lista', {
            'rut': '19.876.543-0', 'email': 'daniela@laserena.cl', 'first_name': 'Daniela', 'last_name': 'Rojas',
            'rol': 'Funcionario', 'delegacion': 'LAS_COMPANIAS'})
        self.assertEqual(respuesta.status_code, 201)
        self.assertTrue(Usuario.objects.get(username='19876543-0').check_password(respuesta.json()['contrasena_temporal']))

    def test_rut_invalido_400(self):
        self.como('11111111-1')
        respuesta = self.enviar('post', 'usuarios_lista', {'rut': '12345678-0', 'email': 'a@b.cl', 'first_name': 'A',
                                                           'last_name': 'B', 'rol': 'Funcionario', 'delegacion': 'GENERAL',
                                                           'password1': CLAVE, 'password2': CLAVE})
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn('rut', respuesta.json()['detalle'])

    def test_delegado_modifica_funcionario_y_sin_is_active_sigue_activo(self):
        self.como('33333333-3')
        respuesta = self.enviar('put', 'usuarios_detalle', {
            'email': 'camila@laserena.cl', 'first_name': 'Camila', 'last_name': 'Rojas', 'telefono': '9 8765 4321',
            'rol': 'Funcionario', 'delegacion': 'LAS_COMPANIAS'}, self.func.pk)
        self.assertEqual(respuesta.status_code, 200, respuesta.json())
        self.func.refresh_from_db()
        self.assertEqual(self.func.telefono, '+56 9 8765 4321')
        self.assertTrue(self.func.is_active)
        self.assertTrue(Auditoria.objects.filter(entidad='Usuario', evento='MODIFICACION', canal='API').exists())

    def test_coordinador_no_modifica_al_administrador(self):
        self.como('22222222-2')
        respuesta = self.enviar('put', 'usuarios_detalle', {'email': 'x@x.cl', 'first_name': 'X', 'last_name': 'Y',
                                                            'rol': 'Admin', 'delegacion': 'GENERAL'}, self.admin.pk)
        self.assertEqual(respuesta.status_code, 403)

    def test_nadie_se_desactiva_a_si_mismo(self):
        self.como('11111111-1')
        respuesta = self.enviar('put', 'usuarios_detalle', {'email': self.admin.email, 'first_name': 'A', 'last_name': 'B',
                                                            'rol': 'Admin', 'delegacion': 'GENERAL', 'is_active': False}, self.admin.pk)
        self.assertEqual(respuesta.status_code, 400)

    def test_solo_el_administrador_elimina_y_con_historial_409(self):
        self.crear(usuario=self.func)
        self.como('22222222-2')
        self.assertEqual(self.enviar('delete', 'usuarios_detalle', pk=self.companero.pk).status_code, 403)
        self.como('11111111-1')
        self.assertEqual(self.enviar('delete', 'usuarios_detalle', pk=self.func.pk).status_code, 409)
        self.assertEqual(self.enviar('delete', 'usuarios_detalle', pk=self.companero.pk).status_code, 200)


# ---------------------------------------------------------------------------
# Mantenedor 3: Territorios
# ---------------------------------------------------------------------------
class TerritoriosApiTest(BaseApi):
    def test_funcionario_ve_los_territorios_de_su_delegacion(self):
        self.como('55555555-5')
        nombres = {fila['nombre'] for fila in self.get('territorios_lista').json()}
        self.assertEqual(nombres, {'Sector Alto', 'Sector Bajo'})
        self.assertEqual(self.get('territorios_detalle', self.territorio_rural.pk).status_code, 404)

    def test_coordinador_crea_y_no_se_repite_en_la_delegacion(self):
        self.como('22222222-2')
        datos = {'nombre': 'Villa El Indio', 'delegacion': self.datos['delegacion'].pk, 'estado': 'ACTIVO'}
        self.assertEqual(self.enviar('post', 'territorios_lista', datos).status_code, 201)
        repetido = self.enviar('post', 'territorios_lista', datos)
        self.assertEqual(repetido.status_code, 400)
        self.assertIn('nombre', repetido.json()['detalle'])

    def test_modificar(self):
        self.como('11111111-1')
        respuesta = self.enviar('put', 'territorios_detalle', {'nombre': 'Sector Alto', 'delegacion': self.datos['delegacion'].pk,
                                                               'estado': 'INACTIVO'}, self.territorio.pk)
        self.assertEqual(respuesta.status_code, 200)
        self.territorio.refresh_from_db()
        self.assertEqual(self.territorio.estado, 'INACTIVO')

    def test_funcionario_no_crea(self):
        self.como('55555555-5')
        self.assertEqual(self.enviar('post', 'territorios_lista', {'nombre': 'X', 'delegacion': 1, 'estado': 'ACTIVO'}).status_code, 403)

    def test_con_actividades_no_se_elimina_409_y_sin_ellas_si(self):
        self.crear(territorio=self.territorio)
        self.como('11111111-1')
        self.assertEqual(self.enviar('delete', 'territorios_detalle', pk=self.territorio.pk).status_code, 409)
        self.assertEqual(self.enviar('delete', 'territorios_detalle', pk=self.territorio_bajo.pk).status_code, 200)
        self.assertFalse(Territorio.objects.filter(pk=self.territorio_bajo.pk).exists())


# ---------------------------------------------------------------------------
# Mantenedor 4: Registro de Atenciones (Gestión Social)
# ---------------------------------------------------------------------------
class AtencionesApiTest(BaseApi):
    def setUp(self):
        super().setUp()
        self.tipo = Catalogo.objects.create(tipo='TIPO_ATENCION', nombre='Ayuda social')
        self.otro_tipo = Catalogo.objects.create(tipo='TIPO_ATENCION', nombre='Orientación social')
        self.subtipo = Catalogo.objects.create(tipo='SUBTIPO_ATENCION', nombre='Canasta familiar', padre=self.tipo)

    def campos(self, **extra):
        datos = {'rut_solicitante': '12.312.312-3', 'nombre_solicitante': 'Juan Pérez', 'telefono_solicitante': '912345678',
                 'agregar_solicitante': True, 'tipo_atencion': self.tipo.pk, 'detalle_solicitud': 'Reparar techumbre',
                 'requiere_visita': True}
        datos.update(extra)
        return datos

    def test_funcionario_registra_y_queda_a_su_nombre(self):
        self.como('55555555-5')
        respuesta = self.enviar('post', 'atenciones_lista', self.campos())
        self.assertEqual(respuesta.status_code, 201, respuesta.json())
        atencion = AtencionSocial.objects.get()
        self.assertEqual((atencion.usuario, atencion.solicitante.rut), (self.func, '12312312-3'))
        self.assertEqual(respuesta.json()['solicitante'], 'Juan Pérez')  # sin RUT ni teléfono para el Funcionario
        self.assertEqual(respuesta.json()['estado'], 'PENDIENTE')
        self.assertTrue(Auditoria.objects.filter(entidad='AtencionSocial', evento='CREACION', canal='API').exists())

    def test_subtipo_de_otro_tipo_400(self):
        self.como('55555555-5')
        respuesta = self.enviar('post', 'atenciones_lista', self.campos(tipo_atencion=self.otro_tipo.pk, subtipo_atencion=self.subtipo.pk))
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn('subtipo_atencion', respuesta.json()['detalle'])

    def test_sin_detalle_400(self):
        self.como('55555555-5')
        respuesta = self.enviar('post', 'atenciones_lista', self.campos(detalle_solicitud=''))
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn('detalle_solicitud', respuesta.json()['detalle'])

    def test_delegado_y_coordinador_no_registran(self):
        for rut in ['33333333-3', '22222222-2']:
            self.como(rut)
            self.assertEqual(self.enviar('post', 'atenciones_lista', self.campos()).status_code, 403, rut)

    def test_administrador_ve_rut_y_telefono(self):
        self.como('55555555-5')
        pk = self.enviar('post', 'atenciones_lista', self.campos()).json()['id']
        self.como('11111111-1')
        self.assertEqual(self.get('atenciones_detalle', pk).json()['solicitante']['rut'], '12312312-3')

    def test_otro_funcionario_no_ve_ni_modifica_la_atencion_ajena(self):
        self.como('55555555-5')
        pk = self.enviar('post', 'atenciones_lista', self.campos()).json()['id']
        self.como('77777777-7')  # misma delegación, pero no la registró
        self.assertEqual(self.get('atenciones_detalle', pk).status_code, 404)
        self.como('33333333-3')  # el Delegado la ve, pero no la modifica
        self.assertEqual(self.get('atenciones_detalle', pk).status_code, 200)
        self.assertEqual(self.enviar('put', 'atenciones_detalle', self.campos(), pk).status_code, 403)

    def test_quien_la_registro_la_modifica(self):
        self.como('55555555-5')
        pk = self.enviar('post', 'atenciones_lista', self.campos()).json()['id']
        respuesta = self.enviar('put', 'atenciones_detalle', self.campos(accion_pendiente='Visita el lunes'), pk)
        self.assertEqual(respuesta.status_code, 200, respuesta.json())
        atencion = AtencionSocial.objects.get(pk=pk)
        self.assertEqual((atencion.accion_pendiente, atencion.usuario), ('Visita el lunes', self.func))

    def test_solo_el_administrador_elimina_y_las_actividades_quedan(self):
        self.como('55555555-5')
        pk = self.enviar('post', 'atenciones_lista', self.campos()).json()['id']
        actividad = self.crear(usuario=self.func)
        Actividad.objects.filter(pk=actividad.pk).update(solicitud_id=pk)
        self.assertEqual(self.enviar('delete', 'atenciones_detalle', pk=pk).status_code, 403)
        self.como('11111111-1')
        self.assertEqual(self.enviar('delete', 'atenciones_detalle', pk=pk).status_code, 200)
        actividad.refresh_from_db()
        self.assertIsNone(actividad.solicitud)


# ---------------------------------------------------------------------------
# Transacción 1: Ausencias
# ---------------------------------------------------------------------------
class AusenciasApiTest(BaseApi):
    def registrar(self, persona='55555555-5', **extra):
        datos = {'persona': persona, 'tipo': 'VACACIONES', 'desde': self.hoy.isoformat(),
                 'hasta': (self.hoy + timedelta(days=2)).isoformat(), 'observacion': 'Feriado legal'}
        datos.update(extra)
        return self.enviar('post', 'ausencias_lista', datos)

    def test_delegado_registra_para_su_funcionario(self):
        self.como('33333333-3')
        respuesta = self.registrar()
        self.assertEqual(respuesta.status_code, 201, respuesta.json())
        ausencia = Ausencia.objects.get()
        self.assertEqual((ausencia.usuario, ausencia.registrado_por), (self.func, self.delegado))
        self.assertEqual(respuesta.json()['dias'], 3)
        self.assertNotIn('observacion', respuesta.json())  # dato sensible: solo el Administrador
        self.assertTrue(Auditoria.objects.filter(entidad='Ausencia', evento='CREACION', canal='API').exists())

    def test_delegado_no_registra_a_funcionarios_de_otra_delegacion(self):
        self.como('33333333-3')
        respuesta = self.registrar(persona='88888888-8')
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn('persona', respuesta.json()['detalle'])

    def test_fechas_invertidas_400(self):
        self.como('11111111-1')
        respuesta = self.registrar(hasta=(self.hoy - timedelta(days=3)).isoformat())
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn('hasta', respuesta.json()['detalle'])

    def test_solo_el_administrador_modifica_y_conserva_quien_la_registro(self):
        self.como('33333333-3')
        pk = self.registrar().json()['id']
        cambio = {'persona': '55555555-5', 'tipo': 'ADMINISTRATIVO', 'desde': self.hoy.isoformat(), 'hasta': self.hoy.isoformat()}
        self.assertEqual(self.enviar('put', 'ausencias_detalle', cambio, pk).status_code, 403)
        self.como('11111111-1')
        respuesta = self.enviar('put', 'ausencias_detalle', cambio, pk)
        self.assertEqual(respuesta.status_code, 200, respuesta.json())
        ausencia = Ausencia.objects.get(pk=pk)
        self.assertEqual((ausencia.tipo, ausencia.registrado_por), ('ADMINISTRATIVO', self.delegado))
        self.assertIn('observacion', respuesta.json())

    def test_eliminar(self):
        self.como('33333333-3')
        pk = self.registrar().json()['id']
        self.assertEqual(self.enviar('delete', 'ausencias_detalle', pk=pk).status_code, 200)
        self.assertFalse(Ausencia.objects.exists())

    def test_funcionario_no_gestiona_ausencias(self):
        self.como('55555555-5')
        self.assertEqual(self.get('ausencias_lista').status_code, 403)


# ---------------------------------------------------------------------------
# Transacción 2: Actividades
# ---------------------------------------------------------------------------
class ActividadesApiTest(BaseApi):
    def campos(self, **extra):
        datos = {'solicitud_problema': 'Vecinos piden poda', 'accion': 'Coordinar poda', 'item': 1,
                 'territorio': self.territorio.pk, 'fecha_realizacion': (self.hoy + timedelta(days=3)).isoformat(),
                 'rut_solicitante': '12.312.312-3', 'nombre_solicitante': 'Juan Pérez',
                 'telefono_solicitante': '912345678', 'agregar_solicitante': True}
        datos.update(extra)
        return datos

    def test_funcionario_registra_un_compromiso(self):
        self.como('55555555-5')
        respuesta = self.enviar('post', 'actividades_lista', self.campos())
        self.assertEqual(respuesta.status_code, 201, respuesta.json())
        actividad = Actividad.objects.get()
        self.assertEqual((actividad.estado, actividad.usuario), ('PROGRAMADA', self.func))
        self.assertEqual(actividad.solicitante.rut, '12312312-3')
        self.assertTrue(Auditoria.objects.filter(entidad='Actividad', evento='CREACION', canal='API').exists())

    def test_realizada_hoy_pasa_a_validacion(self):
        self.como('55555555-5')
        self.enviar('post', 'actividades_lista', self.campos(fecha_realizacion=self.hoy.isoformat()))
        actividad = Actividad.objects.get()
        self.assertEqual(actividad.estado, 'EVIDENCIA_INGRESADA')
        self.assertTrue(Evidencia.objects.filter(actividad=actividad).exists())

    def test_con_tubo_queda_en_el_tubo_de_trabajo(self):
        self.como('55555555-5')
        self.enviar('post', 'actividades_lista', self.campos(tubo=True, fecha_realizacion=None))
        self.assertEqual(Actividad.objects.get().estado, 'EN_TUBO')

    def test_sin_rut_del_solicitante_400(self):
        self.como('55555555-5')
        respuesta = self.enviar('post', 'actividades_lista', self.campos(rut_solicitante=''))
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn('rut_solicitante', respuesta.json()['detalle'])

    def test_aplica_el_maximo_diario_igual_que_la_web(self):
        self.como('55555555-5')
        for _ in range(7):
            self.assertEqual(self.enviar('post', 'actividades_lista', self.campos()).status_code, 201)
        respuesta = self.enviar('post', 'actividades_lista', self.campos())
        self.assertEqual(respuesta.status_code, 400)
        self.assertIn('máximo diario', str(respuesta.json()['detalle']['general']))

    def test_coordinador_no_registra(self):
        self.como('22222222-2')
        self.assertEqual(self.enviar('post', 'actividades_lista', self.campos()).status_code, 403)

    def test_rut_y_telefono_del_atendido_solo_para_el_administrador(self):
        self.como('55555555-5')
        pk = self.enviar('post', 'actividades_lista', self.campos()).json()['id']
        self.assertEqual(self.get('actividades_detalle', pk).json()['solicitante'], 'Juan Pérez')
        self.como('11111111-1')
        self.assertEqual(self.get('actividades_detalle', pk).json()['solicitante']['rut'], '12312312-3')

    def test_cada_perfil_ve_lo_de_su_delegacion(self):
        propia = self.crear(usuario=self.func)
        ajena = self.crear(usuario=self.otro, territorio=self.territorio_rural)
        self.como('77777777-7')  # compañero de la misma delegación
        ids = {fila['id'] for fila in self.get('actividades_lista').json()}
        self.assertEqual(ids, {propia.pk})
        self.assertEqual(self.get('actividades_detalle', ajena.pk).status_code, 404)

    def test_solo_el_administrador_modifica(self):
        actividad = self.crear(usuario=self.func)
        self.como('55555555-5')
        self.assertEqual(self.enviar('put', 'actividades_detalle', self.campos(), actividad.pk).status_code, 403)
        self.como('11111111-1')
        respuesta = self.enviar('put', 'actividades_detalle', self.campos(accion='Poda coordinada'), actividad.pk)
        self.assertEqual(respuesta.status_code, 200, respuesta.json())
        actividad.refresh_from_db()
        self.assertEqual(actividad.accion, 'Poda coordinada')

    def test_validada_no_se_elimina_409_pendiente_si(self):
        validada, _ = self.con_evidencia(usuario=self.func)
        Actividad.objects.filter(pk=validada.pk).update(estado='VALIDADA')
        pendiente = self.crear(usuario=self.func)
        self.como('11111111-1')
        self.assertEqual(self.enviar('delete', 'actividades_detalle', pk=validada.pk).status_code, 409)
        self.assertEqual(self.enviar('delete', 'actividades_detalle', pk=pendiente.pk).status_code, 200)
        self.assertTrue(Auditoria.objects.filter(entidad='Actividad', evento='ELIMINACION', canal='API').exists())
