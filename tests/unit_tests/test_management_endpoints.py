# -*- coding: utf-8 -*- {{{
# ===----------------------------------------------------------------------===
#
#                 Installable Component of Eclipse VOLTTRON
#
# ===----------------------------------------------------------------------===
#
# Copyright 2022 Battelle Memorial Institute
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not
# use this file except in compliance with the License. You may obtain a copy
# of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.
#
# ===----------------------------------------------------------------------===
# }}}

"""Unit tests for admin-gated VUI management endpoints (agents install/remove, libraries, authz)."""

import json
from unittest.mock import MagicMock

import pytest

from volttron.client.known_identities import AUTH, CONFIGURATION_STORE, CONTROL, PLATFORM_WEB
from volttron.services.web.vui_endpoints import VUIEndpoints
from volttron.utils.jsonrpc import RemoteError
from web_utils import get_test_web_env, mock_platform_web_service


def _make_vui(mock_platform_web_service, groups=('vui', 'admin')):
    mock_platform_web_service.get_user_claims = lambda _bearer: {'groups': list(groups)}
    vui = VUIEndpoints(mock_platform_web_service)
    vui._rpc = MagicMock()
    return vui


class TestAgentInstallAndRemove:
    def test_non_admin_cannot_install_agent(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service, groups=('vui',))
        env = get_test_web_env('/vui/platforms/my_instance_name/agents', method='POST',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_agents(env, {'source': 'volttron-listener'})
        assert resp.status_code == 403
        vui._rpc.assert_not_called()

    def test_install_agent_rejects_flag_injection(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service)
        env = get_test_web_env('/vui/platforms/my_instance_name/agents', method='POST',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_agents(env, {'source': '--index-url=https://evil.test'})
        assert resp.status_code == 400
        vui._rpc.assert_not_called()

    def test_install_agent_invokes_control_rpc_and_optional_start(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service)
        vui._rpc.side_effect = ['agent-uuid-123', None]
        env = get_test_web_env('/vui/platforms/my_instance_name/agents', method='POST',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_agents(env, {
            'source': 'volttron-listener',
            'vip_identity': 'listener.demo',
            'start': True,
            'agent_config': '{"message": "hello"}',
        })
        assert resp.status_code == 201
        payload = json.loads(resp.get_data(as_text=True))
        assert payload == {'uuid': 'agent-uuid-123', 'identity': 'listener.demo'}
        assert vui._rpc.call_args_list[0].args[0] == CONTROL
        assert vui._rpc.call_args_list[0].args[1] == 'install_agent'
        assert vui._rpc.call_args_list[0].args[2]['source'] == 'volttron-listener'
        assert vui._rpc.call_args_list[0].args[2]['agent_config'] == {'message': 'hello'}
        assert vui._rpc.call_args_list[1].args[:3] == (CONTROL, 'start_agent', 'agent-uuid-123')

    def test_remove_agent_requires_admin_and_removes_uuid(self, mock_platform_web_service):
        vui_non_admin = _make_vui(mock_platform_web_service, groups=('vui',))
        env = get_test_web_env('/vui/platforms/my_instance_name/agents/listener.demo', method='DELETE',
                               HTTP_AUTHORIZATION='BEARER tok')
        assert vui_non_admin.handle_platforms_agents_agent(env, {}).status_code == 403

        vui = _make_vui(mock_platform_web_service)
        vui._rpc.side_effect = ['uuid-999', None]
        resp = vui.handle_platforms_agents_agent(env, {})
        assert resp.status_code == 204
        assert vui._rpc.call_args_list[0].args[:3] == (CONTROL, 'identity_exists', 'listener.demo')
        assert vui._rpc.call_args_list[1].args[:3] == (CONTROL, 'remove_agent', 'uuid-999')

    def test_remove_missing_agent_returns_404(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service)
        vui._rpc.return_value = None
        env = get_test_web_env('/vui/platforms/my_instance_name/agents/missing.agent', method='DELETE',
                               HTTP_AUTHORIZATION='BEARER tok')
        assert vui.handle_platforms_agents_agent(env, {}).status_code == 404


class TestLibrariesEndpoints:
    def test_list_libraries_returns_sorted_list(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service, groups=('vui',))
        env = get_test_web_env('/vui/platforms/my_instance_name/libraries', method='GET',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_libraries(env, {})
        assert resp.status_code == 200
        body = json.loads(resp.get_data(as_text=True))
        assert isinstance(body['libraries'], list)

    def test_install_and_remove_library_require_admin(self, mock_platform_web_service):
        vui_non_admin = _make_vui(mock_platform_web_service, groups=('vui',))
        post_env = get_test_web_env('/vui/platforms/my_instance_name/libraries', method='POST',
                                    HTTP_AUTHORIZATION='BEARER tok')
        del_env = get_test_web_env('/vui/platforms/my_instance_name/libraries/volttron-lib-fake-driver',
                                   method='DELETE', HTTP_AUTHORIZATION='BEARER tok')
        assert vui_non_admin.handle_platforms_libraries(post_env, {'source': 'volttron-lib-fake-driver'}).status_code == 403
        assert vui_non_admin.handle_platforms_libraries_library(del_env, {}).status_code == 403

        vui = _make_vui(mock_platform_web_service)
        vui._rpc.return_value = 'installed'
        post_resp = vui.handle_platforms_libraries(post_env, {
            'source': 'volttron-lib-fake-driver',
            'force': True,
            'allow_prerelease': True,
        })
        assert post_resp.status_code == 201
        assert vui._rpc.call_args.args[:6] == (CONTROL, 'install_library', 'volttron-lib-fake-driver', None, True, True)

        del_resp = vui.handle_platforms_libraries_library(del_env, {})
        assert del_resp.status_code == 204
        assert vui._rpc.call_args.args[:3] == (CONTROL, 'remove_library', 'volttron-lib-fake-driver')


class TestAuthzEndpoints:
    @pytest.mark.parametrize('protected', [PLATFORM_WEB, AUTH, CONTROL, 'control.connection', CONFIGURATION_STORE])
    def test_cannot_modify_protected_platform_identities_over_rest(self, mock_platform_web_service, protected):
        vui = _make_vui(mock_platform_web_service)
        env = get_test_web_env(f'/vui/platforms/my_instance_name/authz/{protected}', method='POST',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_authz_agent(env, {'rpc_capabilities': ['platform.control.install_agent']})
        assert resp.status_code == 403
        vui._rpc.assert_not_called()

    def test_status_rejects_unknown_platform_with_400(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service, groups=('vui',))
        env = get_test_web_env('/vui/platforms/unknown-platform/status', method='GET',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_status(env, {})
        assert resp.status_code == 400
        assert 'Unknown platform' in resp.get_data(as_text=True)
        vui._rpc.assert_not_called()

    def test_non_admin_cannot_read_or_grant_authz(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service, groups=('vui',))
        get_env = get_test_web_env('/vui/platforms/my_instance_name/authz', method='GET',
                                   HTTP_AUTHORIZATION='BEARER tok')
        post_env = get_test_web_env('/vui/platforms/my_instance_name/authz/platform.driver', method='POST',
                                    HTTP_AUTHORIZATION='BEARER tok')
        assert vui.handle_platforms_authz(get_env, {}).status_code == 403
        assert vui.handle_platforms_authz_agent(post_env, {
            'pubsub_capabilities': ['/devices.*/:publish'],
        }).status_code == 403

    def test_grant_authz_calls_auth_service_with_cattrs_structures(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service)
        vui._rpc.return_value = True
        env = get_test_web_env('/vui/platforms/my_instance_name/authz/platform.driver', method='POST',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_authz_agent(env, {
            'pubsub_capabilities': ['/devices.*/:publish'],
            'rpc_capabilities': ['platform.config_store.get_config'],
            'roles': ['driver_role'],
        })
        assert resp.status_code == 200
        assert json.loads(resp.get_data(as_text=True)) == {'identity': 'platform.driver', 'updated': True}
        call = vui._rpc.call_args
        assert call.args == (AUTH, 'create_or_merge_agent_authz')
        assert call.kwargs['identity'] == 'platform.driver'
        assert call.kwargs['pubsub_capabilities'] == {
            'pubsub_capabilities': [{'topic_pattern': '/devices.*/', 'topic_access': 'publish'}]
        }
        assert call.kwargs['rpc_capabilities'] == {
            'rpc_capabilities': [{'resource': 'platform.config_store.get_config'}]
        }
        assert call.kwargs['roles'] == {'agent_roles': [{'role_name': 'driver_role'}]}

    def test_platform_auth_exception_maps_to_403(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service)
        vui._rpc.side_effect = RemoteError(
            'User platform.web does not have access to call platform.auth.create_or_merge_agent_authz',
            exc_type='volttron.types.auth.AuthException',
            exc_args=['Not allowed'],
        )
        env = get_test_web_env('/vui/platforms/my_instance_name/authz/platform.driver', method='POST',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_authz_agent(env, {'pubsub_capabilities': ['/devices.*/:publish']})
        assert resp.status_code == 403


class TestWheelUploadAndHardening:
    @pytest.mark.parametrize('bad_source', ['../escape.whl', '/tmp/abs.whl', 'sub/dir.whl', 'a..b.whl'])
    def test_wheel_upload_rejects_path_traversal_on_agent_and_library(self, mock_platform_web_service, bad_source):
        vui = _make_vui(mock_platform_web_service)
        agent_env = get_test_web_env('/vui/platforms/my_instance_name/agents', method='POST',
                                     HTTP_AUTHORIZATION='BEARER tok')
        lib_env = get_test_web_env('/vui/platforms/my_instance_name/libraries', method='POST',
                                   HTTP_AUTHORIZATION='BEARER tok')
        assert vui.handle_platforms_agents(agent_env, {'source': bad_source, 'wheel_b64': 'AAAA'}).status_code == 400
        assert vui.handle_platforms_libraries(lib_env, {'source': bad_source, 'wheel_b64': 'AAAA'}).status_code == 400
        vui._rpc.assert_not_called()

    def test_wheel_filename_without_payload_or_invalid_b64_rejected(self, mock_platform_web_service):
        vui = _make_vui(mock_platform_web_service)
        env = get_test_web_env('/vui/platforms/my_instance_name/agents', method='POST',
                               HTTP_AUTHORIZATION='BEARER tok')
        assert vui.handle_platforms_agents(env, {'source': 'pkg-1.0-py3-none-any.whl'}).status_code == 400
        assert vui.handle_platforms_agents(env, {'source': 'pkg-1.0-py3-none-any.whl', 'wheel_b64': '!!!not-b64!!!'}).status_code == 400
        vui._rpc.assert_not_called()

    def test_delete_agent_timeout_returns_504(self, mock_platform_web_service):
        from gevent.timeout import Timeout
        vui = _make_vui(mock_platform_web_service)
        vui._rpc.side_effect = ['agent-uuid-1', Timeout(5)]
        env = get_test_web_env('/vui/platforms/my_instance_name/agents/listener.agent', method='DELETE',
                               HTTP_AUTHORIZATION='BEARER tok')
        resp = vui.handle_platforms_agents_agent(env, {})
        assert resp.status_code == 504
