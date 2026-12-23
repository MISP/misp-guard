import asyncio
import datetime
import http.client
import http.server
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from logging.handlers import TimedRotatingFileHandler
from typing import Optional

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from mitmproxy import connection
from mitmproxy.http import Headers
from mitmproxy.options import Options
from mitmproxy.proxy import server_hooks
from mitmproxy.test import taddons, tflow, tutils
from watchdog.events import FileModifiedEvent

from .. import mispguard


def load_pull_scenarios():
    with open("./test/test_pull_scenarios.json", "r") as f:
        scenarios = json.loads(f.read())
    return scenarios


def load_push_scenarios():
    with open("./test/test_push_scenarios.json", "r") as f:
        scenarios = json.loads(f.read())
    return scenarios


def mispguard_server_hooks_data(host: str, port: int):
    """
    Builds the `server_connect` hook data for the given destination.
    """
    server = connection.Server(address=(host, port))
    return server_hooks.ServerConnectionHookData(
        server=server,
        client=connection.Client(peername=("10.0.0.1", 22), sockname=("", 0)),
    )


class TestMispGuard:
    @pytest.fixture(autouse=True)
    def mispguard_addons(self):
        """
        Stops the configuration file watcher of the addons instantiated by the
        tests, the watchers would otherwise pile up for the whole session and
        exhaust the inotify instances available to the user.
        """
        self.addons = []
        yield
        for addon in self.addons:
            addon.observer.stop()
            addon.observer.join()

    def load_mispguard(self) -> mispguard.MispGuard:
        mg = mispguard.MispGuard()
        self.addons.append(mg)

        # stream_large_bodies is registered by the proxyserver addon, which the
        # test context does not load; same definition as in mitmproxy 12.1.1
        options = Options()
        options.add_option("stream_large_bodies", Optional[str], None, "")
        with taddons.context(mg, options=options) as tctx:
            tctx.configure(mg, config="./test/test_config.json")
            self.tctx = tctx

            return mg

    @pytest.mark.asyncio
    async def test_reject_non_minimal_events_index(self, caplog):
        """
        Test that when requesting /events/index endpoint, the request is rejected if the search filter minimal:1 is not set.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        events_index_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/events/index",
            method=b"POST",
            headers=Headers(content_type="application/json"),
            content=b'{"minimal":0, "published":1}',
        )

        flow = tflow.tflow(req=events_index_req)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "{'minimal': 1, 'published': 1} is required for /events/index requests"
            in caplog.text
        )
        assert (
            "request blocked: [POST]/events/index - {'minimal': 1, 'published': 1} is required for /events/index requests"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_reject_non_minimal_galaxy_clusters_rest_search(self, caplog):
        """
        Test that when requesting /galaxy_clusters/restSearch endpoint, the request is rejected if the search filter minimal:1 is not set.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        events_index_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/galaxy_clusters/restSearch",
            method=b"POST",
            headers=Headers(content_type="application/json"),
            content=b'{"minimal":0, "published":1}',
        )

        flow = tflow.tflow(req=events_index_req)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "{'minimal': 1, 'published': 1} is required for /galaxy_clusters/restSearch requests"
            in caplog.text
        )
        assert (
            "request blocked: [POST]/galaxy_clusters/restSearch - {'minimal': 1, 'published': 1} is required for /galaxy_clusters/restSearch requests"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_non_allowed_endpoint_is_blocked(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        event_view_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/users",
            method=b"GET",
        )

        flow = tflow.tflow(req=event_view_req)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert "rejecting non allowed request to /users" in caplog.text
        assert "request blocked: [GET]/users - endpoint not allowed" in caplog.text
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_sync_auth_key_refresh_is_allowed_if_enabled(self, caplog):
        """
        Test that [POST]/users/resetauthkey/me is allowed if the destination
        instance has `allow_sync_auth_key_refresh` enabled.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        reset_auth_key_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/users/resetauthkey/me",
            method=b"POST",
        )

        flow = tflow.tflow(req=reset_auth_key_req)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert "received request - [POST]/users/resetauthkey/me" in caplog.text
        assert flow.response is None

    @pytest.mark.asyncio
    async def test_sync_auth_key_refresh_is_blocked_if_not_enabled(self, caplog):
        """
        Test that [POST]/users/resetauthkey/me is blocked if the destination
        instance does not have `allow_sync_auth_key_refresh` enabled.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        reset_auth_key_req = tutils.treq(
            port=443,
            host="instance2-comp1.com",
            path="/users/resetauthkey/me",
            method=b"POST",
        )

        flow = tflow.tflow(req=reset_auth_key_req)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "endpoint /users/resetauthkey/me is not enabled for instance instance_1_2, "
            "set `allow_sync_auth_key_refresh: true` to allow it" in caplog.text
        )
        assert (
            "request blocked: [POST]/users/resetauthkey/me - endpoint not allowed"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_sync_auth_key_refresh_other_user_is_blocked(self, caplog):
        """
        Test that only the `me` auth key can be refreshed, even if the
        destination instance has `allow_sync_auth_key_refresh` enabled.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        reset_auth_key_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/users/resetauthkey/1",
            method=b"POST",
        )

        flow = tflow.tflow(req=reset_auth_key_req)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert "rejecting non allowed request to /users/resetauthkey/1" in caplog.text
        assert (
            "request blocked: [POST]/users/resetauthkey/1 - endpoint not allowed"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "path",
        [
            "/sightings/bulkSaveSightings/5e168365-4391-44bd-851a-b48a14c30d77",
            "/sightings/restSearch/event",
            "/sightings/filterSightingUuidsForPush/5e168365-4391-44bd-851a-b48a14c30d77",
        ],
    )
    async def test_sightings_are_blocked_if_not_enabled(self, path: str, caplog):
        """
        Test that the sightings are blocked if the destination instance does
        not have `allow_sightings` enabled.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        sightings_req = tutils.treq(
            port=443,
            host="instance2-comp1.com",
            path=path,
            method=b"POST",
            content=b"[]",
        )

        flow = tflow.tflow(req=sightings_req)
        flow.client_conn.peername = ("10.0.0.1", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "endpoint %s is not enabled for instance instance_1_2, "
            "set `allow_sightings: true` to allow it" % path in caplog.text
        )
        assert "request blocked: [POST]%s - endpoint not allowed" % path in caplog.text
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_allowed_domain_from_unknown_src_is_blocked(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()
        test_path = "/torlist/?exit"

        event_view_req = tutils.treq(
            port=443,
            host="snort-org-site.s3.amazonaws.com",
            path=test_path,
            method=b"GET",
        )

        flow = tflow.tflow(req=event_view_req)
        flow.client_conn.peername = ("123.123.123.123", "123")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "source host 123.123.123.123 does not exist in instances hosts mapping"
            in caplog.text
        )
        assert (
            "request blocked: [GET]"
            + test_path
            + " - source host 123.123.123.123 does not exist in instances hosts mapping"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_allowed_domain_from_known_src_is_allowed(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        event_view_req = tutils.treq(
            port=443,
            host="snort-org-site.s3.amazonaws.com",
            path="/test.txt",
            method=b"GET",
        )

        event_view_resp = tutils.tresp(status_code=200)

        flow = tflow.tflow(req=event_view_req, resp=event_view_resp)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert "request from allowed url - skipping further processing" in caplog.text
        assert "response from allowed url - skipping further processing" in caplog.text
        assert (
            "domain snort-org-site.s3.amazonaws.com was allowed by the allowlist"
            in caplog.text
        )
        assert flow.response.status_code == 200
        # allowlisted flows are recorded like the other allowed flows
        assert (
            "request allowed: [GET]/test.txt - source: 20.0.0.2 (instance_2_2)"
            in caplog.text
        )
        assert (
            "response allowed: [GET]/test.txt - source: 20.0.0.2 (instance_2_2)"
            in caplog.text
        )

    @pytest.mark.asyncio
    async def test_allowed_url_from_unknown_src_is_blocked(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()
        test_path = "/torlist/?exit"

        event_view_req = tutils.treq(
            port=443,
            host="www.dan.me.uk",
            path=test_path,
            method=b"GET",
        )

        flow = tflow.tflow(req=event_view_req)
        flow.client_conn.peername = ("123.123.123.123", "123")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "source host 123.123.123.123 does not exist in instances hosts mapping"
            in caplog.text
        )
        assert (
            "request blocked: [GET]"
            + test_path
            + " - source host 123.123.123.123 does not exist in instances hosts mapping"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_allowed_url_from_known_src_is_allowed(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        event_view_req = tutils.treq(
            port=443,
            host="www.dan.me.uk",
            path="/torlist/?exit",
            method=b"GET",
        )

        event_view_resp = tutils.tresp(status_code=200)

        flow = tflow.tflow(req=event_view_req, resp=event_view_resp)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert "request from allowed url - skipping further processing" in caplog.text
        assert "response from allowed url - skipping further processing" in caplog.text
        assert (
            "url http://www.dan.me.uk:443/torlist/?exit was allowed by the allowlist"
            in caplog.text
        )
        assert flow.response.status_code == 200

    @pytest.mark.asyncio
    async def test_pull_event_head_passthrough(self):
        mispguard = self.load_mispguard()

        event_view_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/events/view/385283a1-b5e0-4e10-a532-dce11c365a56",
            method=b"HEAD",
        )

        event_view_resp = tutils.tresp(status_code=200)

        flow = tflow.tflow(req=event_view_req, resp=event_view_resp)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)
        mispguard.response(flow)

        assert flow.response.status_code == 200

    @pytest.mark.asyncio
    async def test_pull_event_empty_response_invalid_json(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        event_view_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1",
            method=b"GET",
        )

        event_view_resp = tutils.tresp(status_code=200)

        flow = tflow.tflow(req=event_view_req, resp=event_view_resp)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1 - invalid JSON body"
            in caplog.text
        )

        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_pull_unknown_src_host(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        event_view_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1",
            method=b"GET",
        )

        flow = tflow.tflow(req=event_view_req)
        flow.client_conn.peername = ("90.0.0.1", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1 - source host 90.0.0.1 does not exist in instances hosts mapping"
            in caplog.text
        )

        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_pull_unknown_dst_host(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        mock_request = tutils.treq(
            port=443,
            host="instance99-comp1.com",
            path="/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1",
            method=b"GET",
        )

        flow = tflow.tflow(req=mock_request)
        flow.client_conn.peername = ("10.0.0.1", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1 - destination host instance99-comp1.com does not exist in instances hosts mapping"
            in caplog.text
        )

        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_dst_port_not_allowed(self, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        mock_request = tutils.treq(
            port=4444,
            host="instance1-comp1.com",
            path="/users/view/me.json",
            method=b"GET",
        )

        flow = tflow.tflow(req=mock_request)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/users/view/me.json - destination port is not allowed"
            " - source: 20.0.0.2 (instance_2_2)" in caplog.text
        )
        # a single record per blocked request
        assert caplog.text.count("request blocked") == 1

        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_compartment_not_reachable(self, caplog):
        """
        Test that a request towards a compartment the source compartment
        cannot reach is blocked, with a single record including the source.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        mock_request = tutils.treq(
            port=443,
            host="instance1-comp2.com",
            path="/users/view/me.json",
            method=b"GET",
        )

        flow = tflow.tflow(req=mock_request)
        # compartment_3 cannot reach compartment_2
        flow.client_conn.peername = ("30.0.0.1", "22")
        mispguard.request(flow)

        assert (
            "request blocked: [GET]/users/view/me.json - cannot reach compartment"
            " - source: 30.0.0.1 (instance_1_3)" in caplog.text
        )
        assert caplog.text.count("request blocked") == 1
        assert flow.response.status_code == 403

    def test_non_http_proxy_options_are_enforced(self, caplog):
        """
        The mitmproxy options that would relay non HTTP traffic without
        presenting it to the HTTP hooks are reset, also when set later.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        for name, value in mg.ENFORCED_PROXY_OPTIONS.items():
            current = getattr(self.tctx.options, name)
            assert (list(current) if isinstance(value, list) else current) == value

        caplog.clear()
        self.tctx.options.update(rawtcp=True, tcp_hosts=["instance1-comp1.com"])

        assert self.tctx.options.rawtcp is False
        assert list(self.tctx.options.tcp_hosts) == []
        assert (
            "mitmproxy option rawtcp set to False, non HTTP traffic is not allowed"
            in caplog.text
        )

    @pytest.mark.parametrize(
        "protocol, make_flow",
        [("TCP", tflow.ttcpflow), ("UDP", tflow.tudpflow)],
    )
    def test_non_http_flow_is_blocked(self, protocol, make_flow, caplog):
        """
        Second line of defence: a raw TCP or UDP flow is recorded and its
        messages are not relayed.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = make_flow()
        getattr(mg, protocol.lower() + "_start")(flow)
        for _ in flow.messages:
            getattr(mg, protocol.lower() + "_message")(flow)

        assert (
            "request blocked: [%s]%s:%s - non HTTP traffic not allowed"
            % ((protocol,) + tuple(flow.server_conn.address))
            in caplog.text
        )
        assert flow.messages[-1].content == b""

    def test_websocket_flow_is_blocked(self, caplog):
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = tflow.twebsocketflow()
        mg.websocket_start(flow)
        mg.websocket_message(flow)

        assert "request blocked: [WebSocket]" in caplog.text
        assert flow.websocket.messages[-1].dropped

    @pytest.mark.parametrize("hook", ["request", "response"])
    def test_unexpected_hook_error_rejects_the_flow(self, hook, caplog):
        """
        mitmproxy forwards a flow when an addon hook raises, an exception
        escaping the evaluation must reject the flow instead.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        def broken(flow):
            raise KeyError("urls")

        mg.get_feed = broken
        flow = tflow.tflow(resp=True)
        getattr(mg, hook)(flow)

        assert (
            "unexpected error in the %s hook, rejecting: KeyError('urls')" % hook
            in caplog.text
        )
        # the rejection is also recorded like every other rejection
        assert (
            "request blocked: [GET]/path - unexpected error, rejecting %s" % hook
            in caplog.text
        )
        assert flow.response.status_code == 403

    def test_unexpected_server_connect_error_refuses_the_connection(self, caplog):
        caplog.set_level("INFO")
        mg = self.load_mispguard()
        mg.config = {}

        data = mispguard_server_hooks_data("instance1-comp1.com", 443)
        mg.server_connect(data)

        assert "unexpected error in the server_connect hook" in caplog.text
        assert data.server.error == "connection not allowed."

    @pytest.mark.parametrize(
        "mutate, error",
        [
            (lambda c: c["allowlist"].pop("urls"), "'urls' is a required property"),
            (
                lambda c: c["compartments_rules"].pop("can_reach"),
                "'can_reach' is a required property",
            ),
            (
                lambda c: c["instances"].__setitem__(
                    "Instance-1", c["instances"].pop("instance_1_1")
                ),
                "'Instance-1' does not match any of the regexes",
            ),
            (
                lambda c: c["allowlist"]["domains"].append("not a domain!"),
                "is not a 'hostname'",
            ),
            (
                lambda c: c["allowlist"]["urls"].append("not a uri"),
                "is not a 'uri'",
            ),
            (
                lambda c: c["instances"]["instance_1_1"]["taxonomies_rules"].pop(
                    "blocked_tags"
                ),
                "'blocked_tags' is a required property",
            ),
            (
                lambda c: next(iter(c["feeds"].values()))["taxonomies_rules"].pop(
                    "allowed_tags"
                ),
                "'allowed_tags' is a required property",
            ),
        ],
    )
    def test_schema_rejects_incomplete_config(self, mutate, error, caplog, tmp_path):
        """
        The keys the TSF relies on are required, and identifiers that do not
        match the identifier pattern are rejected instead of not validated.
        """
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        caplog.set_level("INFO")

        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        mutate(config)
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(config))

        with taddons.context(mg) as tctx:
            with pytest.raises(SystemExit):
                tctx.configure(mg, config=str(config_file))

        assert error in caplog.text

    @pytest.mark.parametrize("shutting_down", [False, True])
    def test_unloading_the_addon_stops_mitmproxy(
        self, shutting_down, caplog, monkeypatch
    ):
        """
        mitmproxy unloads the addon when the script file is modified; if the
        new version fails to load, mitmproxy would keep running without the
        TSF. The addon stops mitmproxy unless it is already shutting down.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        with taddons.context(mg) as tctx:
            stopped = []
            monkeypatch.setattr(tctx.master, "shutdown", lambda: stopped.append(True))
            if shutting_down:
                tctx.master.should_exit.set()
            mg.stop_proxy_if_unloaded()

        assert stopped == ([] if shutting_down else [True])
        assert (
            "MispGuard unloaded while mitmproxy is running" in caplog.text
        ) is not shutting_down

    @pytest.mark.asyncio
    async def test_response_to_a_rejected_request_is_not_evaluated(self, caplog):
        """
        The 403 set by the TOE when it rejects a request goes through the
        response hook: it is not evaluated again and the rejection is
        recorded once, with the declared source instance.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        req = tutils.treq(
            port=443, host="unknown.example", path="/events/view/1", method=b"GET"
        )
        flow = tflow.tflow(req=req, resp=False)
        flow.client_conn.peername = ("10.0.0.1", "22")
        mispguard.request(flow)
        mispguard.response(flow)

        assert flow.response.status_code == 403
        assert caplog.text.count("request blocked:") == 1
        assert (
            "request blocked: [GET]/events/view/1 - destination host unknown.example "
            "does not exist in instances hosts mapping - source: 10.0.0.1 (instance_1_1)"
            in caplog.text
        )
        assert "response allowed" not in caplog.text

    def test_watchdog_logger_level(self):
        """
        logging.yaml sets the level of the watchdog logger, its records
        below WARNING are not written.
        """
        import logging

        assert logging.getLogger("watchdog").level == logging.WARNING

    def test_flow_checks_do_not_keep_flows_in_memory(self):
        """
        The flow based checks must not be cached, a cache keyed by the flow
        keeps the processed flows and their message bodies referenced.
        """
        for method in ("can_reach_compartment", "can_reach_dst_host_port"):
            assert not hasattr(getattr(mispguard.MispGuard, method), "cache_info")

    def feed_flow(
        self,
        path: str,
        fixture_file: str = None,
        status_code: int = 200,
        host: str = "feed1.com",
        port: int = 443,
        method: bytes = b"GET",
        client_ip: str = "10.0.0.1",
    ):
        """
        Builds a feed fetch flow, optionally with the response body loaded from
        a fixture file.
        """
        feed_req = tutils.treq(port=port, host=host, path=path, method=method)

        content = b""
        if fixture_file is not None:
            with open(fixture_file, "rb") as f:
                content = f.read()

        feed_resp = tutils.tresp(
            status_code=status_code,
            headers=Headers(content_type="application/json"),
            content=content,
        )

        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = (client_ip, "22")

        return flow

    @pytest.mark.asyncio
    async def test_feed_manifest_blocked_events_are_removed(self, caplog):
        """
        Test that the feed events matching a block rule are removed from the
        feed manifest.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/manifest.json",
            "./test/fixtures/test_feed_manifest.json",
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "received feed request - [GET]/doc/misp/feed-osint/manifest.json"
            in caplog.text
        )
        assert (
            "event 1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a002 removed from the `feed_1` "
            "feed manifest - event has blocked tag: tlp:red" in caplog.text
        )
        assert "1 of 3 events removed from the `feed_1` feed manifest" in caplog.text
        assert flow.response.status_code == 200

        # the rewritten body must stay consistent with the response headers
        assert flow.response.headers["content-length"] == str(
            len(flow.response.raw_content)
        )

        manifest = json.loads(flow.response.text)
        assert list(manifest.keys()) == [
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a001",
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a003",
        ]

    @pytest.mark.asyncio
    async def test_feed_manifest_non_blocked_events_are_untouched(self, caplog):
        """
        Test that a feed manifest without any blocked event is passed through
        unmodified.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        with open("./test/fixtures/test_feed_manifest.json", "rb") as f:
            fixture = f.read()

        # `feed_2` has no blocked tags and allows tlp:clear/tlp:white, the
        # tlp:red event of the fixture is dropped by the required taxonomy check
        manifest = json.loads(fixture)
        del manifest["1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a002"]

        feed_req = tutils.treq(
            port=443, host="feed2.com", path="/feeds/misp/manifest.json", method=b"GET"
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(manifest).encode(),
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert "removed from the `feed_2` feed manifest" not in caplog.text
        assert flow.response.status_code == 200
        assert json.loads(flow.response.text) == manifest

    @pytest.mark.asyncio
    async def test_feed_manifest_required_taxonomies(self, caplog):
        """
        Test that the feed manifest required taxonomies rules are checked on the
        event metadata.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        feed_req = tutils.treq(
            port=443, host="feed2.com", path="/feeds/misp/manifest.json", method=b"GET"
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(
                {
                    "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a004": {
                        "info": "OSINT - event without the required taxonomy",
                        "Tag": [{"name": "type:OSINT"}],
                    }
                }
            ).encode(),
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "event 1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a004 removed from the `feed_2` "
            "feed manifest - event is missing required taxonomy: tlp" in caplog.text
        )
        assert flow.response.status_code == 200
        assert json.loads(flow.response.text) == {}

    @pytest.mark.asyncio
    async def test_feed_manifest_required_taxonomy_non_allowed_tag(self, caplog):
        """
        Test that an event holding a non-allowed tag of a required taxonomy is
        blocked, even if it also holds an allowed tag of that taxonomy.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        feed_req = tutils.treq(
            port=443, host="feed2.com", path="/feeds/misp/manifest.json", method=b"GET"
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(
                {
                    "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a005": {
                        "info": "OSINT - event with an allowed and a non-allowed tlp tag",
                        "Tag": [{"name": "tlp:clear"}, {"name": "tlp:red"}],
                    }
                }
            ).encode(),
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "event 1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a005 removed from the `feed_2` "
            "feed manifest - event has a non-allowed tag of required taxonomy tlp: "
            "tlp:red" in caplog.text
        )
        assert flow.response.status_code == 200
        assert json.loads(flow.response.text) == {}

    @pytest.mark.asyncio
    async def test_feed_event_required_taxonomy_untagged_attribute(self, caplog):
        """
        Test that an event holding an allowed tag of a required taxonomy is
        passed through when its attributes are not tagged.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        feed_req = tutils.treq(
            port=443,
            host="feed2.com",
            path="/feeds/misp/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a006.json",
            method=b"GET",
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(
                {
                    "Event": {
                        "info": "OSINT - event with an allowed tlp tag",
                        "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a006",
                        "Tag": [{"name": "tlp:clear"}],
                        "Attribute": [
                            {
                                "category": "Network activity",
                                "type": "domain",
                                "value": "evil3.example.com",
                                "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0b006",
                            }
                        ],
                    }
                }
            ).encode(),
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert "request blocked" not in caplog.text
        assert flow.response.status_code == 200

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tags, allowed",
        [
            (["TLP:CLEAR"], True),
            (["tlp:clear", "TLP:AMBER"], False),
        ],
    )
    async def test_feed_manifest_required_taxonomy_letter_case(
        self, tags: list, allowed: bool, caplog
    ):
        """
        Test that the tags of a required taxonomy are recognized regardless of
        their letter case.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        manifest = {
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a009": {
                "info": "OSINT - event with upper case tlp tags",
                "Tag": [{"name": tag} for tag in tags],
            }
        }
        feed_req = tutils.treq(
            port=443, host="feed2.com", path="/feeds/misp/manifest.json", method=b"GET"
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(manifest).encode(),
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert flow.response.status_code == 200
        assert json.loads(flow.response.text) == (manifest if allowed else {})

    @pytest.mark.asyncio
    async def test_feed_event_blocked_attribute_category_letter_case(self, caplog):
        """
        Test that the blocked attribute categories are matched regardless of
        their letter case.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        feed_req = tutils.treq(
            port=443,
            host="feed1.com",
            path="/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a010.json",
            method=b"GET",
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(
                {
                    "Event": {
                        "info": "OSINT - event with a lower case category",
                        "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a010",
                        "Attribute": [
                            {
                                "category": "person",
                                "type": "first-name",
                                "value": "John",
                                "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0b010",
                            }
                        ],
                    }
                }
            ).encode(),
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/"
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a010.json - attribute with a blocked "
            "category: person" in caplog.text
        )
        assert flow.response.status_code == 403

    def feed_event_with_tagged_attribute_flow(
        self, host: str, path: str, attribute_tag: str
    ):
        """
        Builds a feed event fetch flow, the event is tagged tlp:clear and holds
        a single attribute tagged with `attribute_tag`.
        """
        feed_req = tutils.treq(port=443, host=host, path=path, method=b"GET")
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(
                {
                    "Event": {
                        "info": "OSINT - event with a tagged attribute",
                        "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a007",
                        "Tag": [{"name": "tlp:clear"}],
                        "Attribute": [
                            {
                                "category": "Network activity",
                                "type": "domain",
                                "value": "evil4.example.com",
                                "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0b007",
                                "Tag": [{"name": attribute_tag}],
                            }
                        ],
                    }
                }
            ).encode(),
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        return flow

    @pytest.mark.asyncio
    async def test_feed_event_attribute_blocked_tag(self, caplog):
        """
        Test that a feed event is blocked if one of its attributes holds a
        blocked tag, even if the event itself is not.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_event_with_tagged_attribute_flow(
            "feed1.com",
            "/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a007.json",
            "tlp:red",
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/"
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a007.json - attribute with a blocked "
            "tag: tlp:red" in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_event_attribute_required_taxonomy_non_allowed_tag(self, caplog):
        """
        Test that a feed event is blocked if one of its attributes holds a
        non-allowed tag of a required taxonomy, even if the event itself holds
        an allowed one.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_event_with_tagged_attribute_flow(
            "feed2.com",
            "/feeds/misp/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a007.json",
            "tlp:amber",
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/feeds/misp/"
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a007.json - attribute has a non-allowed "
            "tag of required taxonomy tlp: tlp:amber" in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_event_non_blocked(self, caplog):
        """
        Test that a feed event not matching any block rule is passed through.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a001.json",
            "./test/fixtures/test_feed_event_non-blocked.json",
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert "request blocked" not in caplog.text
        assert flow.response.status_code == 200

    @pytest.mark.asyncio
    async def test_feed_event_blocked_attribute_type(self, caplog):
        """
        Test that a feed event matching a block rule is blocked.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a003.json",
            "./test/fixtures/test_feed_event_blocked_attribute_type.json",
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/"
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a003.json - attribute with a blocked "
            "type: email" in caplog.text
        )
        assert flow.response.status_code == 403

    def feed_event_with_object_flow(self, object_name: str, attribute_type: str):
        """
        Builds a feed event fetch flow, the event holds an object, an event
        report and a note without distribution level, as in the feed exports.
        """
        feed_req = tutils.treq(
            port=443,
            host="feed1.com",
            path="/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a008.json",
            method=b"GET",
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(
                {
                    "Event": {
                        "info": "OSINT - event with an object",
                        "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a008",
                        "Tag": [{"name": "tlp:clear"}],
                        "Object": [
                            {
                                "name": object_name,
                                "meta-category": "network",
                                "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0c008",
                                "Attribute": [
                                    {
                                        "category": "Network activity",
                                        "type": attribute_type,
                                        "value": "evil5.example.com",
                                        "object_relation": "domain",
                                        "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0b008",
                                    }
                                ],
                            }
                        ],
                        "EventReport": [
                            {
                                "name": "report",
                                "content": "report content",
                                "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0d008",
                            }
                        ],
                        "Note": [
                            {
                                "note": "note content",
                                "uuid": "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0e008",
                            }
                        ],
                    }
                }
            ).encode(),
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        return flow

    @pytest.mark.asyncio
    async def test_feed_event_with_object_non_blocked(self, caplog):
        """
        Test that a feed event holding entities without distribution level is
        passed through.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_event_with_object_flow("domain-ip", "domain")
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert "request blocked" not in caplog.text
        assert flow.response.status_code == 200

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "object_name, attribute_type, expected_log",
        [
            ("person", "domain", "object with a blocked type: person"),
            ("domain-ip", "email", "attribute with a blocked type: email"),
        ],
    )
    async def test_feed_event_with_object_blocked(
        self, object_name: str, attribute_type: str, expected_log: str, caplog
    ):
        """
        Test that the rules are still checked on the feed event objects without
        distribution level.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_event_with_object_flow(object_name, attribute_type)
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/"
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a008.json - %s"
            % expected_log
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_event_signature_passthrough(self, caplog):
        """
        Test that the signature of a protected feed event is passed through.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        signature = (
            b"-----BEGIN PGP SIGNATURE-----\n\nc2lnbmF0dXJl\n"
            b"-----END PGP SIGNATURE-----\n"
        )

        feed_req = tutils.treq(
            port=443,
            host="feed1.com",
            path="/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a001.asc",
            method=b"GET",
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="text/plain"),
            content=signature,
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "received feed request - [GET]/doc/misp/feed-osint/"
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a001.asc" in caplog.text
        )
        assert "`feed_1` feed event signature response, passthrough" in caplog.text
        assert "request blocked" not in caplog.text
        assert flow.response.status_code == 200
        assert flow.response.content == signature

    @pytest.mark.asyncio
    async def test_feed_signature_of_non_event_is_blocked(self, caplog):
        """
        Test that only the signature of an event can be fetched.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow("/doc/misp/feed-osint/manifest.asc")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "rejecting non allowed feed request to /doc/misp/feed-osint/manifest.asc"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_cache_is_blocked_if_not_enabled(self, caplog):
        """
        Test that the feed cache is not fetchable if the feed does not have
        `allow_caching` enabled.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow("/doc/misp/feed-osint/hashes.csv")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "endpoint /doc/misp/feed-osint/hashes.csv is not enabled for the `feed_1` "
            "feed, set `allow_caching: true` to allow it" in caplog.text
        )
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/hashes.csv - endpoint not "
            "allowed" in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_cache_is_allowed_if_enabled(self, caplog):
        """
        Test that the feed cache is fetched as is if the feed has
        `allow_caching` enabled, its content can not be filtered.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        cache = (
            b"1cc7bcb1a0f04c2e8c1cb3e0b9f0a001,1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a001\n"
            b"1cc7bcb1a0f04c2e8c1cb3e0b9f0a002,1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a002\n"
        )

        feed_req = tutils.treq(
            port=443, host="feed2.com", path="/feeds/misp/hashes.csv", method=b"GET"
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="text/csv"),
            content=cache,
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert "received feed request - [GET]/feeds/misp/hashes.csv" in caplog.text
        assert "`feed_2` feed cache response, passthrough" in caplog.text
        assert "request blocked" not in caplog.text
        assert flow.response.status_code == 200
        assert flow.response.content == cache

    @pytest.mark.asyncio
    async def test_feed_cache_wrong_method_is_blocked(self, caplog):
        """
        Test that the feed cache can only be fetched with a GET request.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/feeds/misp/hashes.csv", host="feed2.com", method=b"POST"
        )
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "rejecting non allowed feed request to /feeds/misp/hashes.csv"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_non_allowed_endpoint_is_blocked(self, caplog):
        """
        Test that only the manifest and the event files of a feed can be fetched.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow("/doc/misp/feed-osint/hashes.txt")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "rejecting non allowed feed request to /doc/misp/feed-osint/hashes.txt"
            in caplog.text
        )
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/hashes.txt - endpoint not "
            "allowed" in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_request_from_unknown_src_host_is_blocked(self, caplog):
        """
        Test that only the configured instances can fetch a feed.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/manifest.json",
            "./test/fixtures/test_feed_manifest.json",
            client_ip="99.99.99.99",
        )
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/manifest.json - source host "
            "99.99.99.99 does not exist in instances hosts mapping" in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_request_to_non_feed_path_is_blocked(self, caplog):
        """
        Test that a request to a feed host outside of the configured feed url is
        blocked as any other non sync related request.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow("/doc/misp/other-feed/manifest.json")
        mispguard.request(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "destination host feed1.com does not exist in instances hosts mapping"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status_code", [301, 302, 304, 307, 308])
    async def test_feed_non_200_response_passthrough(self, status_code: int, caplog):
        """
        Test that a feed response without event data (not modified or
        redirection) is passed through.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/manifest.json", status_code=status_code
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert "request blocked" not in caplog.text
        assert flow.response.status_code == status_code

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status_code", [201, 203, 206])
    async def test_feed_non_200_success_response_is_blocked(
        self, status_code: int, caplog
    ):
        """
        Test that a successful feed response other than 200 is blocked, even if
        its content would not match any block rule, as MISP may ingest it.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a003.json",
            "./test/fixtures/test_feed_event_blocked_attribute_type.json",
            status_code=status_code,
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/"
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a003.json - unexpected feed response "
            "status code %d" % status_code in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_invalid_manifest_is_blocked(self, caplog):
        """
        Test that a feed manifest that is not a JSON document is blocked.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        feed_req = tutils.treq(
            port=443,
            host="feed1.com",
            path="/doc/misp/feed-osint/manifest.json",
            method=b"GET",
        )
        feed_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="text/html"),
            content=b"<html>not a manifest</html>",
        )
        flow = tflow.tflow(req=feed_req, resp=feed_resp)
        flow.client_conn.peername = ("10.0.0.1", "22")

        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/doc/misp/feed-osint/manifest.json - invalid JSON "
            "body" in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_feed_host_connection_is_allowed(self, caplog):
        """
        Test that connections to a configured feed host are allowed.
        """
        caplog.set_level("DEBUG")
        mispguard = self.load_mispguard()

        data = mispguard_server_hooks_data("feed1.com", 443)
        mispguard.server_connect(data)
        assert data.server.error is None

        data = mispguard_server_hooks_data("feed1.com", 4444)
        mispguard.server_connect(data)
        assert data.server.error == "connection not allowed."

    @staticmethod
    def assert_scenario_records(scenario: dict, caplog):
        """
        A status code 403 is also set when the request is rejected, the
        allowed scenarios assert the allowed records of both stages.
        """
        flow = "[%s]%s - source: %s (" % (
            scenario["method"],
            scenario["url"],
            scenario["client"]["ip"],
        )
        if scenario["expected_status_code"] == 200:
            assert "request allowed: " + flow in caplog.text
            assert "response allowed: " + flow in caplog.text
            assert "request blocked" not in caplog.text
        else:
            assert "response allowed" not in caplog.text

    @pytest.mark.asyncio
    @pytest.mark.parametrize("scenario", load_pull_scenarios(), ids=lambda s: s["name"])
    async def test_rules_pull(self, scenario: dict, caplog):
        """
        Test that when trying to pull an event with a matching block rule / compartment rule the request returns the correct status code
        """
        caplog.set_level("INFO")
        caplog.clear()
        mispguard = self.load_mispguard()
        event_view_req = tutils.treq(
            host=scenario["host"],
            port=scenario["port"],
            path=scenario["url"],
            method=scenario["method"],
        )

        with open(scenario["fixture_file"], "rb") as f:
            fixture = f.read()

        mock_response = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=fixture,
        )

        flow = tflow.tflow(req=event_view_req, resp=mock_response)
        flow.client_conn.peername = (
            scenario["client"]["ip"],
            scenario["client"]["port"],
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert flow.response.status_code == scenario["expected_status_code"], (
            f"Expected status code {scenario['expected_status_code']} but got {flow.response.status_code} for scenario {scenario['name']}"
        )
        assert "MispGuard initialized" in caplog.text
        self.assert_scenario_records(scenario, caplog)
        for expected_log in scenario["expected_logs"]:
            # debug logs
            # print(caplog.text)
            assert expected_log in caplog.text, (
                f"expected log {expected_log} not found for scenario {scenario['name']}"
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("scenario", load_push_scenarios(), ids=lambda s: s["name"])
    async def test_rules_push(self, scenario: dict, caplog):
        """
        Test that when trying to push an event with a matching block rule / compartment rule the request returns the correct status code
        """
        caplog.set_level("INFO")
        caplog.clear()
        mispguard = self.load_mispguard()

        with open(scenario["fixture_file"], "rb") as f:
            fixture = f.read()

        event_view_req = tutils.treq(
            host=scenario["host"],
            port=scenario["port"],
            path=scenario["url"],
            method=scenario["method"],
            headers=Headers(content_type="application/json"),
            content=fixture,
        )

        event_view_resp = tutils.tresp(
            status_code=200, headers=Headers(content_type="application/json")
        )

        flow = tflow.tflow(req=event_view_req, resp=event_view_resp)
        flow.client_conn.peername = (
            scenario["client"]["ip"],
            scenario["client"]["port"],
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert flow.response.status_code == scenario["expected_status_code"], (
            f"Expected status code {scenario['expected_status_code']} but got {flow.response.status_code} for scenario {scenario['name']}"
        )
        assert "MispGuard initialized" in caplog.text
        self.assert_scenario_records(scenario, caplog)
        for expected_log in scenario["expected_logs"]:
            # print(caplog.text)
            assert expected_log in caplog.text, (
                f"expected log {expected_log} not found for scenario {scenario['name']}"
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "scenario",
        [
            "test_event_xuserorguuid-blocked_sharing_group",
            "test_event_xuserorguuid-attribute_blocked_sharing_group",
            "test_event_xuserorguuid-object-attribute_blocked_sharing_group",
        ],
    )
    async def test_pull_XUserOrgUUID_mismatch(self, scenario: str, caplog):
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        events_view_req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path="/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1",
            method=b"GET",
            headers=Headers(content_type="application/json"),
        )

        with open("test/fixtures/" + scenario + ".json", "rb") as f:
            fixture = f.read()

        event_view_resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=fixture,
        )

        # should be 87c33ffe-f83c-4eb1-be09-51f767f6fd5a
        event_view_resp.headers["X-UserOrgUUID"] = (
            "8b9661a3-8544-4f8d-94be-cd7ebe87e922"
        )

        flow = tflow.tflow(req=events_view_req, resp=event_view_resp)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)
        mispguard.response(flow)

        assert "MispGuard initialized" in caplog.text
        assert (
            "request blocked: [GET]/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1 - user with organisation uuid: 8b9661a3-8544-4f8d-94be-cd7ebe87e922 (X-UserOrgUUID) not in sharing group"
            in caplog.text
        )
        assert flow.response.status_code == 403

    @pytest.mark.asyncio
    async def test_pull_XUserOrgUUID_all_orgs_server_skips_check(self, caplog):
        """
        Test that the X-UserOrgUUID check is skipped when a server of the
        sharing group has the `all_orgs` flag, every organisation of that
        server is then part of the sharing group.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        with open(
            "test/fixtures/test_event_xuserorguuid-blocked_sharing_group.json", "r"
        ) as f:
            fixture = json.load(f)

        event = fixture.get("Event", fixture)
        event["SharingGroup"]["SharingGroupServer"] = [
            {"all_orgs": True, "server_id": "0", "sharing_group_id": "1"}
        ]

        path = "/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1"
        req = tutils.treq(
            port=443,
            host="instance1-comp1.com",
            path=path,
            method=b"GET",
            headers=Headers(content_type="application/json"),
        )
        resp = tutils.tresp(
            status_code=200,
            headers=Headers(content_type="application/json"),
            content=json.dumps(fixture).encode(),
        )
        # not a member organisation of the sharing group
        resp.headers["X-UserOrgUUID"] = "8b9661a3-8544-4f8d-94be-cd7ebe87e922"

        flow = tflow.tflow(req=req, resp=resp)
        flow.client_conn.peername = ("20.0.0.2", "22")
        mispguard.request(flow)
        mispguard.response(flow)

        assert (
            "sharing group server with `all_orgs` flag found, skip X-UserOrgUUID check"
            in caplog.text
        )
        assert "(X-UserOrgUUID) not in sharing group" not in caplog.text
        assert flow.response.status_code == 200

    @pytest.mark.asyncio
    async def test_pull_XUserOrgUUID_does_not_persist_across_flows(self, caplog):
        """
        The X-UserOrgUUID header of a response must only apply to that flow, it
        must not leak into the instance rules used by later flows.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        path = "/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0/includeWarninglistHits:0/excludeLocalTags:1"
        with open(
            "test/fixtures/test_event_xuserorguuid-blocked_sharing_group.json", "rb"
        ) as f:
            fixture = f.read()

        def pull_event(user_org_uuid=None):
            req = tutils.treq(
                port=443,
                host="instance1-comp1.com",
                path=path,
                method=b"GET",
                headers=Headers(content_type="application/json"),
            )
            resp = tutils.tresp(
                status_code=200,
                headers=Headers(content_type="application/json"),
                content=fixture,
            )
            if user_org_uuid is not None:
                resp.headers["X-UserOrgUUID"] = user_org_uuid
            flow = tflow.tflow(req=req, resp=resp)
            flow.client_conn.peername = ("20.0.0.2", "22")
            mispguard.request(flow)
            mispguard.response(flow)
            return flow

        # first flow: org not in the sharing group, blocked
        first = pull_event("8b9661a3-8544-4f8d-94be-cd7ebe87e922")
        assert first.response.status_code == 403

        # second flow: no header, the org membership check must be skipped
        caplog.clear()
        second = pull_event()
        assert "(X-UserOrgUUID) not in sharing group" not in caplog.text
        assert second.response.status_code == 200

        for instance_rules in mispguard.config["instances"].values():
            assert "X-UserOrgUUID" not in instance_rules

    @pytest.mark.parametrize("config", ["./test/not-found.json", ""])
    def test_no_config_file(self, config, caplog) -> mispguard.MispGuard:
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        caplog.set_level("INFO")

        with taddons.context(mg) as tctx:
            with pytest.raises(SystemExit) as exit_info:
                tctx.configure(mg, config=config)

        assert exit_info.value.code == 1
        assert (
            "failed to load config file, use: `--set config=config.json`" in caplog.text
        )
        assert mg.config == {}

    def test_invalid_config_file(self, caplog) -> mispguard.MispGuard:
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        caplog.set_level("INFO")

        with taddons.context(mg) as tctx:
            with pytest.raises(SystemExit) as exit_info:
                tctx.configure(mg, config="./test/fixtures/test_invalid_config.json")

        assert exit_info.value.code == 1
        assert "failed to load config file: " in caplog.text
        assert mg.config == {}

    def test_schema_validation_error_does_not_log_schema(self, caplog, tmp_path):
        """
        Test that a configuration rejected by the schema logs the validation
        error and its location, not the whole schema.
        """
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        caplog.set_level("INFO")

        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        config["instances"]["instance_1_1"]["port"] = "not a port"
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(config))

        with taddons.context(mg) as tctx:
            with pytest.raises(SystemExit):
                tctx.configure(mg, config=str(config_file))

        assert (
            "failed to load config file: invalid configuration: 'not a port' is not "
            "of type 'integer' (at: instances/instance_1_1/port)" in caplog.text
        )
        assert "$schema" not in caplog.text
        assert "description" not in caplog.text

    @pytest.mark.asyncio
    async def test_allowed_flow_is_logged_with_source(self, caplog):
        """
        Test that the flows passing every check are logged with their source.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a001.json",
            "./test/fixtures/test_feed_event_non-blocked.json",
        )
        mispguard.request(flow)
        mispguard.response(flow)

        path = "/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a001.json"
        assert (
            "request allowed: [GET]%s - source: 10.0.0.1 (instance_1_1)" % path
            in caplog.text
        )
        assert (
            "response allowed: [GET]%s - source: 10.0.0.1 (instance_1_1)" % path
            in caplog.text
        )
        assert flow.response.status_code == 200

    @pytest.mark.asyncio
    async def test_blocked_flow_is_logged_with_source(self, caplog):
        """
        Test that the blocked flows are logged with their source, and not
        logged as allowed.
        """
        caplog.set_level("INFO")
        mispguard = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a003.json",
            "./test/fixtures/test_feed_event_blocked_attribute_type.json",
        )
        mispguard.request(flow)
        mispguard.response(flow)

        assert (
            "request blocked: [GET]/doc/misp/feed-osint/"
            "1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a003.json - attribute with a blocked "
            "type: email - source: 10.0.0.1 (instance_1_1)" in caplog.text
        )
        assert "response allowed" not in caplog.text
        assert flow.response.status_code == 403

    def test_shutdown_is_logged(self, caplog):
        caplog.set_level("INFO")
        mg = mispguard.MispGuard()

        with taddons.context(mg) as tctx:
            tctx.master.should_exit.set()
            mg.done()

        assert "MispGuard shutting down" in caplog.text
        assert "MispGuard unloaded while mitmproxy is running" not in caplog.text

    def test_config_reload(self, caplog, tmp_path):
        """
        Test that a modified config file is reloaded, that an invalid one is
        rejected while the previous configuration keeps being enforced, and
        that the directory of the config file is the one watched.
        """
        caplog.set_level("INFO")
        mg = mispguard.MispGuard()
        self.addons.append(mg)

        config_file = tmp_path / "config.json"
        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        config_file.write_text(json.dumps(config))

        with taddons.context(mg) as tctx:
            tctx.configure(mg, config=str(config_file))
            assert mg.watched_dir == str(tmp_path)
            assert mg.config["feeds"]["feed_1"]["allow_caching"] is False

            # valid modification, applied
            config["feeds"]["feed_1"]["allow_caching"] = True
            config_file.write_text(json.dumps(config))
            mg.config_watcher.reload_if_changed(str(config_file))
            assert mg.config["feeds"]["feed_1"]["allow_caching"] is True

            # invalid modification, rejected without stopping the guard
            config_file.write_text(json.dumps({"instances": {}}))
            mg.config_watcher.reload_if_changed(str(config_file))
            assert (
                "failed to reload config file, keeping the previous configuration"
                in caplog.text
            )
            assert mg.config["feeds"]["feed_1"]["allow_caching"] is True
            assert "instance_1_1" in mg.config["instances_host_mapping"].values()

            # unreadable file (e.g. replaced during a save), the watcher must
            # not raise, watchdog would stop dispatching the later changes
            config_file.unlink()
            mg.config_watcher.reload_if_changed(str(config_file))
            assert (
                "failed to read config file %s, keeping the previous configuration"
                % config_file
                in caplog.text
            )
            assert mg.config["feeds"]["feed_1"]["allow_caching"] is True

    # Tests of the coverage gaps of the EAL 4 test analysis (docs/eal4/ATE.md
    # Section 5.9, G-01 to G-26), each test names the gaps it covers.

    EVENT_VIEW_PATH = (
        "/events/view/385283a1-b5e0-4e10-a532-dce11c365a56/deleted[]:0/deleted[]:1"
        "/excludeGalaxy:1/includeEventCorrelations:0/includeFeedCorrelations:0"
        "/includeWarninglistHits:0/excludeLocalTags:1"
    )
    SHADOW_ATTRIBUTES_PATH = (
        "/shadow_attributes/index/all:1/timestamp:0/limit:1000/page:1"
        "/deleted[]:0/deleted[]:1.json"
    )

    @staticmethod
    def fixture(name: str):
        with open("./test/fixtures/" + name, "r") as f:
            return json.load(f)

    @staticmethod
    def http_flow(
        host: str,
        path: str,
        method: str = "GET",
        src: str = "20.0.0.2",
        port: int = 443,
        request=None,
        response=None,
        status_code: int = 200,
        response_headers: dict = None,
    ):
        """
        Builds an HTTP flow, `request` and `response` are the message bodies:
        bytes are sent as they are, other values are serialised as JSON.
        """

        def body(content):
            return (
                content if isinstance(content, bytes) else json.dumps(content).encode()
            )

        req = {"host": host, "port": port, "path": path, "method": method.encode()}
        req["headers"] = Headers(content_type="application/json")
        if request is not None:
            req["content"] = body(request)
        resp = {"status_code": status_code}
        resp["headers"] = Headers(content_type="application/json")
        if response is not None:
            resp["content"] = body(response)

        flow = tflow.tflow(req=tutils.treq(**req), resp=tutils.tresp(**resp))
        for name, value in (response_headers or {}).items():
            flow.response.headers[name] = value
        flow.client_conn.peername = (src, 22)
        return flow

    def load_mispguard_with(self, tmp_path, mutate) -> mispguard.MispGuard:
        """
        Loads the addon with the test configuration modified by `mutate`.
        """
        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        mutate(config)
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(config))

        mg = mispguard.MispGuard()
        self.addons.append(mg)
        with taddons.context(mg) as tctx:
            tctx.configure(mg, config=str(config_file))
            self.tctx = tctx
        return mg

    @staticmethod
    def evaluate(mg: mispguard.MispGuard, flow) -> None:
        mg.request(flow)
        mg.response(flow)

    @staticmethod
    def assert_blocked(flow, caplog, reason: str, source: str = None) -> None:
        record = "request blocked: [%s]%s - %s" % (
            flow.request.method,
            flow.request.path,
            reason,
        )
        if source is not None:
            record += " - source: %s" % source
        assert record in caplog.text
        assert flow.response.status_code == 403
        assert flow.response.content == b"Forbidden"
        assert flow.response.headers["Content-Type"] == "text/plain"

    @staticmethod
    def assert_allowed(flow, caplog, source: str) -> None:
        for stage in ("request", "response"):
            assert (
                "%s allowed: [%s]%s - source: %s"
                % (stage, flow.request.method, flow.request.path, source)
                in caplog.text
            )
        assert "request blocked" not in caplog.text
        assert flow.response.status_code == 200

    @pytest.mark.asyncio
    async def test_instances_are_recognised_by_host_name_and_ip_address(self, caplog):
        """G-01: source given by its host name, destination by its IP address."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "10.0.0.1",
            self.EVENT_VIEW_PATH,
            src="instance1-comp2.com",
            response=self.fixture("test_event_non-blocked.json"),
        )
        self.evaluate(mg, flow)

        self.assert_allowed(flow, caplog, "instance1-comp2.com (instance_2_1)")
        assert flow.src_instance_id == "instance_2_1"
        assert flow.dst_instance_id == "instance_1_1"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "method, path",
        [
            ("GET", "/events/add/metadata:1"),
            ("PUT", "/events/edit/385283a1-b5e0-4e10-a532-dce11c365a56"),
            ("POST", "/events/view/385283a1-b5e0-4e10-a532-dce11c365a56"),
            ("GET", "/servers/postTest"),
            ("POST", "/galaxy_clusters/view/8faab056-4212-4e80-8b54-b7eadec6b739"),
        ],
    )
    async def test_method_mismatch_on_a_mediated_path_is_blocked(
        self, method, path, caplog
    ):
        """G-02: a mediated path requested with another method is rejected."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp1.com",
            path,
            method=method,
            request=self.fixture("test_event_non-blocked.json"),
        )
        self.evaluate(mg, flow)

        assert "rejecting non allowed request to %s" % path in caplog.text
        self.assert_blocked(
            flow, caplog, "endpoint not allowed", "20.0.0.2 (instance_2_2)"
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "method, path, body",
        [
            ("GET", "/servers/getVersion", None),
            ("POST", "/servers/postTest", {"testString": "misp-guard"}),
            ("GET", "/users/view/me.json", None),
            ("GET", "/servers/getAvailableSyncFilteringRules", None),
            ("POST", "/events/filterEventIdsForPush", []),
            ("POST", "/events/index", {"minimal": 1, "published": 1}),
            ("POST", "/galaxy_clusters/restSearch", {"minimal": 1, "published": 1}),
            ("HEAD", "/events/view/385283a1-b5e0-4e10-a532-dce11c365a56", None),
        ],
    )
    async def test_mediated_endpoint_is_forwarded(self, method, path, body, caplog):
        """G-03, G-04: the mediated endpoints are forwarded."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp1.com", path, method=method, request=body, response={}
        )
        self.evaluate(mg, flow)

        self.assert_allowed(flow, caplog, "20.0.0.2 (instance_2_2)")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("path", ["/events/index", "/galaxy_clusters/restSearch"])
    @pytest.mark.parametrize(
        "body, reason",
        [
            (
                {"minimal": 1},
                "{'minimal': 1, 'published': 1} is required for %s requests",
            ),
            (
                {"minimal": 1, "published": 0},
                "{'minimal': 1, 'published': 1} is required for %s requests",
            ),
            (
                {"published": 1},
                "{'minimal': 1, 'published': 1} is required for %s requests",
            ),
            (b"not json", "unexpected error, rejecting request"),
        ],
    )
    async def test_index_requests_require_minimal_and_published(
        self, path, body, reason, caplog
    ):
        """G-04: index requests without `minimal: 1, published: 1` are rejected."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow("instance1-comp1.com", path, method="POST", request=body)
        self.evaluate(mg, flow)

        self.assert_blocked(flow, caplog, reason.replace("%s", path))

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "path, request_body",
        [
            (
                "/sightings/filterSightingUuidsForPush/385283a1-b5e0-4e10-a532-dce11c365a56",
                [],
            ),
            ("/sightings/restSearch/event", {"uuid": "x"}),
            ("/sightings/bulkSaveSightings/385283a1-b5e0-4e10-a532-dce11c365a56", []),
        ],
    )
    async def test_sightings_are_allowed_if_enabled(self, path, request_body, caplog):
        """G-05: sighting endpoints towards an instance with `allow_sightings`."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp4.com",
            path,
            method="POST",
            src="10.0.0.1",
            request=request_body,
            response=[],
        )
        self.evaluate(mg, flow)

        self.assert_allowed(flow, caplog, "10.0.0.1 (instance_1_1)")

    @pytest.mark.asyncio
    async def test_untagged_event_is_blocked_if_taxonomies_are_required(self, caplog):
        """G-06: an event without `Tag` property under required taxonomies."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        event = self.fixture("test_event_non-blocked.json")
        assert "Tag" not in event["Event"]
        flow = self.http_flow(
            "instance1-comp1.com",
            "/events/add/metadata:1",
            method="POST",
            src="40.0.0.1",
            request=event,
        )
        self.evaluate(mg, flow)

        self.assert_blocked(
            flow,
            caplog,
            "event is missing required taxonomies",
            "40.0.0.1 (instance_1_4)",
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tags, reason",
        [
            (None, "attribute is missing required taxonomies"),
            ([{"name": "pap:white"}], "attribute is missing required taxonomy: tlp"),
            ([{"name": "tlp:amber"}], "attribute is missing required taxonomy: tlp"),
            (
                [{"name": "tlp:green"}, {"name": "tlp:amber"}],
                "attribute has a non-allowed tag of required taxonomy tlp: tlp:amber",
            ),
            ([{"name": "tlp:green"}], None),
        ],
    )
    async def test_shadow_attributes_required_taxonomies(self, tags, reason, caplog):
        """G-07: required taxonomies of the shadow attributes."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        shadow_attributes = self.fixture("test_shadow_attributes_blocked_tag.json")
        shadow_attribute = shadow_attributes[0]["ShadowAttribute"]
        shadow_attribute.pop("Tag")
        if tags is not None:
            shadow_attribute["Tag"] = tags
        flow = self.http_flow(
            "instance1-comp4.com",
            self.SHADOW_ATTRIBUTES_PATH,
            src="10.0.0.1",
            response=shadow_attributes,
        )
        self.evaluate(mg, flow)

        if reason is None:
            self.assert_allowed(flow, caplog, "10.0.0.1 (instance_1_1)")
        else:
            self.assert_blocked(flow, caplog, reason, "10.0.0.1 (instance_1_1)")

    @pytest.mark.asyncio
    async def test_event_with_a_non_allowed_tag_of_a_required_taxonomy(self, caplog):
        """G-07: reason of a non-allowed tag on an instance flow."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        event = self.fixture("test_event_non-blocked.json")
        event["Event"]["Tag"] = [{"name": "tlp:green"}, {"name": "TLP:Amber"}]
        flow = self.http_flow(
            "instance1-comp1.com",
            "/events/add/metadata:1",
            method="POST",
            src="40.0.0.1",
            request=event,
        )
        self.evaluate(mg, flow)

        self.assert_blocked(
            flow,
            caplog,
            "event has a non-allowed tag of required taxonomy tlp: TLP:Amber",
        )

    @staticmethod
    def relationship(related_object_type: str, related_object: dict) -> dict:
        with open(
            "./test/fixtures/test_push_analyst_relationship_non-blocked.json"
        ) as f:
            relationship = json.load(f)
        relationship["Relationship"]["related_object_type"] = related_object_type
        relationship["Relationship"]["related_object"] = related_object
        return relationship

    @pytest.mark.asyncio
    @pytest.mark.parametrize("distribution", ["0", "1"])
    @pytest.mark.parametrize(
        "related_object_type, related_object, reason",
        [
            (
                "GalaxyCluster",
                lambda d: {"GalaxyCluster": {"distribution": d}},
                "galaxy cluster has blocked distribution level: 0",
            ),
            (
                "Note",
                lambda d: {"note": "a note", "distribution": d},
                "analyst data has blocked distribution level: 0",
            ),
            (
                "Opinion",
                lambda d: {"opinion": "50", "distribution": d},
                "analyst data has blocked distribution level: 0",
            ),
            (
                "Relationship",
                lambda d: {
                    "distribution": "1",
                    "related_object_type": "GalaxyCluster",
                    "related_object": {"GalaxyCluster": {"distribution": d}},
                },
                "galaxy cluster has blocked distribution level: 0",
            ),
        ],
    )
    async def test_analyst_relationship_related_object_rules(
        self, related_object_type, related_object, reason, distribution, caplog
    ):
        """G-08: relationship to a galaxy cluster, note, opinion, relationship."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp1.com",
            "/analyst_data/pushAnalystData",
            method="POST",
            request=self.relationship(
                related_object_type, related_object(distribution)
            ),
            response={},
        )
        self.evaluate(mg, flow)

        if distribution == "0":
            self.assert_blocked(flow, caplog, reason, "20.0.0.2 (instance_2_2)")
        else:
            self.assert_allowed(flow, caplog, "20.0.0.2 (instance_2_2)")

    @pytest.mark.asyncio
    async def test_pull_XUserOrgUUID_member_organisation_is_allowed(self, caplog):
        """G-09: header naming a member organisation of the sharing group."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp1.com",
            self.EVENT_VIEW_PATH,
            response=self.fixture("test_event_xuserorguuid-blocked_sharing_group.json"),
            response_headers={"X-UserOrgUUID": "87c33ffe-f83c-4eb1-be09-51f767f6fd5a"},
        )
        self.evaluate(mg, flow)

        self.assert_allowed(flow, caplog, "20.0.0.2 (instance_2_2)")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "user_org_uuid, allowed",
        [
            ("87c33ffe-f83c-4eb1-be09-51f767f6fd5a", True),
            ("8b9661a3-8544-4f8d-94be-cd7ebe87e922", False),
        ],
    )
    async def test_pull_XUserOrgUUID_object_attribute_sharing_group(
        self, user_org_uuid, allowed, caplog
    ):
        """G-09: the header checked against an object attribute's own sharing group."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        event = self.fixture(
            "test_event_xuserorguuid-object-attribute_blocked_sharing_group.json"
        )
        obj = event["Event"]["Object"][0]
        obj["Attribute"][0]["SharingGroup"] = obj.pop("SharingGroup")
        # only the sharing group is evaluated, not the blocked tag of the fixture
        obj["Attribute"][0]["Tag"] = []
        flow = self.http_flow(
            "instance1-comp1.com",
            self.EVENT_VIEW_PATH,
            response=event,
            response_headers={"X-UserOrgUUID": user_org_uuid},
        )
        self.evaluate(mg, flow)

        if allowed:
            self.assert_allowed(flow, caplog, "20.0.0.2 (instance_2_2)")
        else:
            self.assert_blocked(
                flow,
                caplog,
                "user with organisation uuid: %s (X-UserOrgUUID) not in sharing group"
                % user_org_uuid,
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "host, path, src, body, reason",
        [
            (
                "instance1-comp1.com",
                "/events/add/metadata:1",
                "20.0.0.2",
                {"event": {}},
                "no `Event` property in request body",
            ),
            (
                "instance1-comp1.com",
                "/events/add/metadata:1",
                "20.0.0.2",
                b"not json",
                "invalid JSON body",
            ),
            (
                "instance1-comp1.com",
                "/events/edit/385283a1-b5e0-4e10-a532-dce11c365a56",
                "20.0.0.2",
                b"",
                "invalid JSON body",
            ),
            (
                "instance1-comp1.com",
                "/galaxies/pushCluster",
                "20.0.0.2",
                b"not json",
                "Expecting value: line 1 column 1 (char 0)",
            ),
            (
                "instance1-comp4.com",
                "/sightings/bulkSaveSightings/385283a1-b5e0-4e10-a532-dce11c365a56",
                "10.0.0.1",
                b"not json",
                "Expecting value: line 1 column 1 (char 0)",
            ),
            (
                "instance1-comp1.com",
                "/analyst_data/pushAnalystData",
                "20.0.0.2",
                b"not json",
                "Expecting value: line 1 column 1 (char 0)",
            ),
        ],
    )
    async def test_unparsable_request_body_is_blocked(
        self, host, path, src, body, reason, caplog
    ):
        """G-10: request bodies that cannot be parsed."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(host, path, method="POST", src=src, request=body)
        self.evaluate(mg, flow)

        self.assert_blocked(flow, caplog, reason)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "path, body, reason",
        [
            ("EVENT", b"not json", "invalid JSON body"),
            ("EVENT", {"event": {}}, "no `Event` property in request body"),
            ("SHADOW", b"not json", "invalid JSON body"),
            (
                "/galaxy_clusters/view/8faab056-4212-4e80-8b54-b7eadec6b739",
                b"not json",
                "invalid JSON body",
            ),
            (
                "/analyst_data/index/Note/uuid[]:9c0e3e20-b1ea-4473-81d2-845c4399c36d.json",
                b"not json",
                "Expecting value: line 1 column 1 (char 0)",
            ),
        ],
    )
    async def test_unparsable_response_body_is_blocked(
        self, path, body, reason, caplog
    ):
        """G-10: response bodies that cannot be parsed."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()
        path = {
            "EVENT": self.EVENT_VIEW_PATH,
            "SHADOW": self.SHADOW_ATTRIBUTES_PATH,
        }.get(path, path)

        flow = self.http_flow("instance1-comp1.com", path, response=body)
        self.evaluate(mg, flow)

        assert "request allowed: [GET]%s" % path in caplog.text
        self.assert_blocked(flow, caplog, reason, "20.0.0.2 (instance_2_2)")

    @pytest.mark.asyncio
    async def test_empty_message_bodies_are_blocked(self, caplog):
        """G-10: `empty message body` and `empty request body`."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp1.com", "/events/add/metadata:1", method="POST"
        )
        flow.request.content = None
        self.evaluate(mg, flow)
        self.assert_blocked(flow, caplog, "empty message body")

        flow = self.http_flow("instance1-comp1.com", self.EVENT_VIEW_PATH, response={})
        flow.response.content = None
        self.evaluate(mg, flow)
        self.assert_blocked(flow, caplog, "empty message body")

        flow = self.http_flow(
            "instance1-comp1.com",
            self.EVENT_VIEW_PATH,
            response=self.fixture("test_event_non-blocked.json"),
        )
        mg.request(flow)
        flow.request.content = None
        mg.response(flow)
        self.assert_blocked(flow, caplog, "empty request body")

    @pytest.mark.asyncio
    async def test_invalid_feed_manifest_body_is_blocked(self, caplog):
        """G-10: a feed manifest that is not a JSON object."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.feed_flow("/doc/misp/feed-osint/manifest.json")
        flow.response.content = b"[]"
        self.evaluate(mg, flow)

        self.assert_blocked(flow, caplog, "invalid feed manifest body")

    @staticmethod
    def malformed_event(part: str) -> dict:
        with open("./test/fixtures/test_event_non-blocked.json") as f:
            event = json.load(f)
        attribute = dict(event["Event"]["Attribute"][0])
        if part == "attribute without type":
            del event["Event"]["Attribute"][0]["type"]
        if part == "attribute without category":
            del event["Event"]["Attribute"][0]["category"]
        if part == "object without name":
            event["Event"]["Object"] = [{"distribution": "5", "Attribute": [attribute]}]
        if part == "object without attributes":
            event["Event"]["Object"] = [{"distribution": "5", "name": "file"}]
        if part == "relationship without related_object_type":
            event["Event"]["Relationship"] = [{"distribution": "1"}]
        return event

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "part",
        [
            "attribute without type",
            "attribute without category",
            "object without name",
            "object without attributes",
            "relationship without related_object_type",
        ],
    )
    @pytest.mark.parametrize("stage", ["request", "response"])
    async def test_malformed_message_is_rejected(self, part, stage, caplog):
        """
        G-11: a malformed message raises an unexpected error in the evaluation,
        the inner catch of the hook rejects it with its reason.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        event = self.malformed_event(part)
        if stage == "request":
            flow = self.http_flow(
                "instance1-comp1.com",
                "/events/add/metadata:1",
                method="POST",
                request=event,
            )
        else:
            flow = self.http_flow(
                "instance1-comp1.com", self.EVENT_VIEW_PATH, response=event
            )
        self.evaluate(mg, flow)

        self.assert_blocked(
            flow,
            caplog,
            "unexpected error, rejecting %s" % stage,
            "20.0.0.2 (instance_2_2)",
        )
        # handled by the inner catch, not by the hook level `fail_closed`
        assert "unexpected error in the" not in caplog.text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "body",
        [[{"GalaxyCluster": {}}], [{}], {"GalaxyCluster": {"distribution": "1"}}],
    )
    async def test_malformed_galaxy_cluster_push_is_rejected(self, body, caplog):
        """G-11: galaxy cluster without distribution, or not a list."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp1.com", "/galaxies/pushCluster", method="POST", request=body
        )
        self.evaluate(mg, flow)

        self.assert_blocked(flow, caplog, "unexpected error, rejecting request")

    @pytest.mark.asyncio
    async def test_allowlisted_flow_from_undeclared_source_response(self, caplog):
        """G-12: response hook of an allowlisted flow from an undeclared source."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "snort-org-site.s3.amazonaws.com", "/rules.tar.gz", src="99.9.9.9"
        )
        mg.response(flow)

        self.assert_blocked(
            flow,
            caplog,
            "source host 99.9.9.9 does not exist in instances hosts mapping",
            "99.9.9.9",
        )
        assert "response allowed" not in caplog.text

    @pytest.mark.asyncio
    async def test_allowlisted_domain_on_another_port_and_path(self, caplog):
        """G-12: the domain allowlist applies to every port and path."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "snort-org-site.s3.amazonaws.com",
            "/other/path?x=1",
            port=8080,
            response=b"binary",
        )
        self.evaluate(mg, flow)

        self.assert_allowed(flow, caplog, "20.0.0.2 (instance_2_2)")
        assert flow.response.content == b"binary"

    @staticmethod
    def add_feeds(config: dict) -> None:
        feed_1 = config["feeds"]["feed_1"]
        config["feeds"]["feed_3"] = dict(feed_1, url="http://feed3.com:8080/misp")
        # the same host and base path as feed_1, one level deeper and with
        # other rules
        config["feeds"]["feed_4"] = dict(
            config["feeds"]["feed_2"],
            url="https://feed1.com/doc/misp/feed-osint/sub",
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "host, port, path, feed_id",
        [
            ("feed3.com", 8080, "/misp/manifest.json", "feed_3"),
            ("feed1.com", 443, "/doc/misp/feed-osint/manifest.json", "feed_1"),
            ("feed1.com", 443, "/doc/misp/feed-osint/sub/manifest.json", "feed_4"),
        ],
    )
    async def test_feed_url_port_scheme_and_overlapping_paths(
        self, host, port, path, feed_id, caplog, tmp_path
    ):
        """
        G-13: feed url with an explicit port and the `http` scheme, and
        overlapping feed paths on one host (most specific first).
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard_with(tmp_path, self.add_feeds)

        flow = self.feed_flow(path, host=host, port=port)
        flow.response.content = b"{}"
        self.evaluate(mg, flow)

        assert flow.feed_id == feed_id
        self.assert_allowed(flow, caplog, "10.0.0.1 (instance_1_1)")

    @pytest.mark.asyncio
    async def test_feed_port_is_part_of_the_feed_url(self, caplog, tmp_path):
        """G-13: the default port of the scheme does not match `feed3.com:8080`."""
        caplog.set_level("INFO")
        mg = self.load_mispguard_with(tmp_path, self.add_feeds)

        flow = self.feed_flow("/misp/manifest.json", host="feed3.com", port=80)
        self.evaluate(mg, flow)

        self.assert_blocked(
            flow,
            caplog,
            "destination host feed3.com does not exist in instances hosts mapping",
        )

    @pytest.mark.asyncio
    async def test_non_allowed_feed_response_is_blocked(self, caplog):
        """G-14: response hook for a non mediated feed endpoint."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.feed_flow("/doc/misp/feed-osint/other.txt")
        mg.response(flow)

        assert (
            "rejecting non allowed feed response from /doc/misp/feed-osint/other.txt"
            in caplog.text
        )
        self.assert_blocked(flow, caplog, "endpoint not allowed")

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status_code", [404, 500])
    async def test_feed_error_response_is_forwarded_unaltered(
        self, status_code, caplog
    ):
        """G-15: feed error responses are forwarded unaltered."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/manifest.json", status_code=status_code
        )
        flow.response.content = b"error page"
        self.evaluate(mg, flow)

        assert flow.response.status_code == status_code
        assert flow.response.content == b"error page"
        assert "request blocked" not in caplog.text

    @pytest.mark.parametrize(
        "host, port, error",
        [
            ("instance1-comp1.com", 443, None),
            ("10.0.0.1", 443, None),
            (
                "instance1-comp1.com",
                8443,
                "destination port 8443 for host instance1-comp1.com is not allowed",
            ),
            ("10.0.0.1", 80, "destination port 80 for host 10.0.0.1 is not allowed"),
            ("snort-org-site.s3.amazonaws.com", 443, None),
            ("snort-org-site.s3.amazonaws.com", 8080, None),
            ("feed1.com", 443, None),
            ("feed1.com", 80, ""),
            ("unknown.example", 443, ""),
        ],
    )
    def test_server_connect_decisions(self, host, port, error, caplog):
        """G-16: the decisions of `server_connect`."""
        caplog.set_level("DEBUG")
        mg = self.load_mispguard()

        data = mispguard_server_hooks_data(host, port)
        mg.server_connect(data)

        if error is None:
            assert data.server.error is None
        else:
            assert data.server.error == "connection not allowed."
            assert error in caplog.text
        assert "unexpected error" not in caplog.text

    @pytest.mark.parametrize(
        "option, value",
        [
            ("rawtcp", True),
            ("websocket", True),
            ("tcp_hosts", [".*"]),
            ("udp_hosts", [".*"]),
            ("ignore_hosts", [".*"]),
            ("allow_hosts", ["instance1-comp1.com"]),
            ("stream_large_bodies", "1k"),
        ],
    )
    def test_proxy_option_is_reverted_after_start_up(self, option, value, caplog):
        """G-17: every enforced option is reverted when changed at run time."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()
        caplog.clear()

        self.tctx.options.update(**{option: value})

        expected = mg.ENFORCED_PROXY_OPTIONS[option]
        current = getattr(self.tctx.options, option)
        assert (list(current) if isinstance(expected, list) else current) == expected
        reason = mg.ENFORCED_PROXY_OPTIONS_REASONS.get(
            option, "non HTTP traffic is not allowed"
        )
        assert (
            "mitmproxy option %s set to %r, %s" % (option, expected, reason)
            in caplog.text
        )

    @pytest.mark.parametrize(
        "mutate, error",
        [
            (
                lambda c: c["feeds"].__setitem__("Feed-1", c["feeds"].pop("feed_1")),
                "'Feed-1' does not match any of the regexes",
            ),
            (
                lambda c: c["compartments_rules"]["can_reach"].__setitem__(
                    "Compartment-1", []
                ),
                "'Compartment-1' does not match any of the regexes",
            ),
            (
                lambda c: c["compartments_rules"]["can_reach"]["compartment_1"].append(
                    "Compartment-2"
                ),
                "'Compartment-2' does not match",
            ),
            (
                lambda c: c["feeds"]["feed_1"].__setitem__("url", "not a uri"),
                "'not a uri' is not a 'uri'",
            ),
            (
                lambda c: c["feeds"]["feed_1"].__setitem__("type", "csv"),
                "'csv' is not one of ['misp']",
            ),
            (
                lambda c: c["allowlist"].pop("domains"),
                "'domains' is a required property",
            ),
            (
                lambda c: c["instances"]["instance_1_1"].pop("blocked_attribute_types"),
                "'blocked_attribute_types' is a required property",
            ),
            (
                lambda c: c["feeds"]["feed_1"].pop("blocked_object_types"),
                "'blocked_object_types' is a required property",
            ),
            (
                lambda c: c["instances"]["instance_1_1"]["taxonomies_rules"].pop(
                    "required_taxonomies"
                ),
                "'required_taxonomies' is a required property",
            ),
        ],
    )
    def test_schema_constraints(self, mutate, error, caplog, tmp_path):
        """G-18: schema constraints not exercised by the other schema tests."""
        caplog.set_level("INFO")

        with pytest.raises(SystemExit) as exit_info:
            self.load_mispguard_with(tmp_path, mutate)

        assert exit_info.value.code == 1
        assert "failed to load config file: invalid configuration: " in caplog.text
        assert error in caplog.text

    def test_non_json_config_file_at_start_up(self, caplog, tmp_path):
        """G-18: a configuration file that is not JSON stops the start-up."""
        caplog.set_level("INFO")
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        config_file = tmp_path / "config.json"
        config_file.write_text("{")

        with taddons.context(mg) as tctx:
            with pytest.raises(SystemExit) as exit_info:
                tctx.configure(mg, config=str(config_file))

        assert exit_info.value.code == 1
        assert "failed to load config file: Expecting property name" in caplog.text
        assert "MispGuard initialized" not in caplog.text

    @staticmethod
    def run_event_loop(tctx, until, timeout: float = 5.0) -> bool:
        """
        Runs the event loop of the test master, which is not running in the
        synchronous tests, until `until()` is true.
        """
        loop = tctx.master.event_loop
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            loop.run_until_complete(asyncio.sleep(0.05))
            if until():
                return True
        return False

    def test_config_reload_is_applied_in_the_event_loop(self, caplog, tmp_path):
        """
        G-19, OI-1: a change detected by the watchdog thread is applied by the
        event loop that evaluates the flows, never by the watchdog thread.
        """
        caplog.set_level("INFO")
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        config_file = tmp_path / "config.json"
        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        config_file.write_text(json.dumps(config))

        with taddons.context(mg) as tctx:
            tctx.configure(mg, config=str(config_file))
            config_before = mg.config

            config["feeds"]["feed_1"]["allow_caching"] = True
            config_file.write_text(json.dumps(config))
            # the watchdog events are dispatched by the observer thread
            event = FileModifiedEvent(str(config_file))
            watcher = threading.Thread(target=mg.config_watcher.dispatch, args=(event,))
            watcher.start()
            watcher.join()
            assert mg.config is config_before

            assert self.run_event_loop(tctx, lambda: mg.config is not config_before)
            assert mg.config["feeds"]["feed_1"]["allow_caching"] is True
            assert "%s modified, reloading addon..." % config_file in caplog.text
            tctx.master.event_loop.close()

    def test_config_reload_on_real_file_system_events(self, caplog, tmp_path):
        """
        G-19: modification and replacement of the configuration file (editors
        save by renaming a temporary copy over it) detected by the observer.
        """
        caplog.set_level("INFO")
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        config_file = tmp_path / "config.json"
        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        config_file.write_text(json.dumps(config))

        with taddons.context(mg) as tctx:
            tctx.configure(mg, config=str(config_file))

            config["allowlist"]["domains"].append("modified.example")
            config_file.write_text(json.dumps(config))
            assert self.run_event_loop(
                tctx, lambda: "modified.example" in mg.config["allowlist"]["domains"]
            )

            config["allowlist"]["domains"].append("moved.example")
            temporary = tmp_path / "config.json.tmp"
            temporary.write_text(json.dumps(config))
            os.replace(temporary, config_file)
            assert self.run_event_loop(
                tctx, lambda: "moved.example" in mg.config["allowlist"]["domains"]
            )
            tctx.master.event_loop.close()

    def test_failure_to_schedule_a_reload_is_logged(self, caplog, monkeypatch):
        """G-19: the watcher thread does not raise when the loop is closed."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        with taddons.context(mg) as tctx:
            loop = tctx.master.event_loop
            call_soon_threadsafe = loop.call_soon_threadsafe

            def closed(callback, *args):
                # mitmproxy also uses the loop to forward the log records
                if callback == mg.config_watcher.reload_if_changed:
                    raise RuntimeError("Event loop is closed")
                return call_soon_threadsafe(callback, *args)

            monkeypatch.setattr(loop, "call_soon_threadsafe", closed)
            mg.config_watcher.on_modified(FileModifiedEvent("./test/test_config.json"))

        assert (
            "failed to schedule the reload of the config file, keeping the "
            "previous configuration: Event loop is closed" in caplog.text
        )

    def test_config_reload_edge_cases(self, caplog, tmp_path):
        """
        G-19, G-23: non JSON and deleted files keep the previous configuration,
        an unchanged file is not reloaded, other files are ignored, and the
        configuration records are written.
        """
        caplog.set_level("INFO")
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        config_file = tmp_path / "config.json"
        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        config_file.write_text(json.dumps(config))

        with taddons.context(mg) as tctx:
            tctx.configure(mg, config=str(config_file))
            loaded = mg.config
            assert "configuration loaded" in caplog.text
            # the loaded configuration is dumped, with the derived mapping
            assert '"instances_host_mapping": {' in caplog.text
            assert "MispGuard initialized" in caplog.text

            caplog.clear()
            mg.config_watcher.reload_if_changed(str(config_file))
            (tmp_path / "other.json").write_text("{")
            mg.config_watcher.reload_if_changed(str(tmp_path / "other.json"))
            assert caplog.text == ""
            assert mg.config is loaded

            config_file.write_text("{")
            mg.config_watcher.reload_if_changed(str(config_file))
            assert "%s modified, reloading addon..." % config_file in caplog.text
            assert (
                "failed to reload config file, keeping the previous configuration: "
                "Expecting property name" in caplog.text
            )
            assert mg.config is loaded

            config_file.unlink()
            mg.configure(True)
            assert (
                "config file %s not found, keeping the previous configuration"
                % config_file
                in caplog.text
            )
            assert mg.config is loaded

    @pytest.mark.asyncio
    async def test_config_option_change_and_flow_after_reload(self, caplog, tmp_path):
        """
        G-19: a change of the `config` option at run time loads and watches
        the new file, the next flows are evaluated with the new rules.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()
        event = self.fixture("test_event_non-blocked.json")

        flow = self.http_flow(
            "instance1-comp1.com", self.EVENT_VIEW_PATH, response=event
        )
        self.evaluate(mg, flow)
        assert flow.response.status_code == 200

        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        config["instances"]["instance_1_1"]["blocked_attribute_types"].append("ip-src")
        other_dir = tmp_path / "other"
        other_dir.mkdir()
        config_file = other_dir / "config.json"
        config_file.write_text(json.dumps(config))

        with taddons.context(mg) as tctx:
            tctx.configure(mg, config=str(config_file))
        assert mg.watched_dir == str(other_dir)

        flow = self.http_flow(
            "instance1-comp1.com", self.EVENT_VIEW_PATH, response=event
        )
        self.evaluate(mg, flow)
        self.assert_blocked(flow, caplog, "attribute with a blocked type: ip-src")

    @pytest.mark.parametrize("missing", ["config.schema.json", "logging.yaml"])
    def test_start_up_without_a_tsf_file(self, missing, tmp_path):
        """G-20: the TOE does not start without its schema or logging file."""
        for name in ("mispguard.py", "config.schema.json", "logging.yaml"):
            if name != missing:
                shutil.copy(name, tmp_path / name)
        shutil.copy("./test/test_config.json", tmp_path / "config.json")
        (tmp_path / "logs").mkdir()

        script = (
            "import sys, mispguard\n"
            "from mitmproxy.test import taddons\n"
            "mg = mispguard.MispGuard()\n"
            "with taddons.context(mg) as tctx:\n"
            "    tctx.configure(mg, config='config.json')\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=60,
        )

        assert result.returncode == 1
        if missing == "logging.yaml":
            assert "No such file or directory: 'logging.yaml'" in result.stderr
        else:
            log = (tmp_path / "logs" / "misp-guard.log").read_text()
            assert (
                "failed to load config file: [Errno 2] No such file or directory: "
                "'config.schema.json'" in log
            )
            assert "MispGuard initialized" not in log

    @staticmethod
    def mitmdump() -> str:
        path = os.path.join(os.path.dirname(sys.executable), "mitmdump")
        return path if os.path.exists(path) else shutil.which("mitmdump")

    def prepare_mitmdump(self, tmp_path) -> None:
        for name in ("mispguard.py", "config.schema.json", "logging.yaml"):
            shutil.copy(name, tmp_path / name)
        (tmp_path / "logs").mkdir()

    def test_command_line_exit_status_on_invalid_configuration(self, tmp_path):
        """G-21: the real command line stops with exit status 1."""
        self.prepare_mitmdump(tmp_path)
        (tmp_path / "config.json").write_text("{}")

        result = subprocess.run(
            [
                self.mitmdump(),
                "-q",
                "-s",
                "mispguard.py",
                "--listen-host",
                "127.0.0.1",
                "-p",
                "0",
                "--set",
                "confdir=%s" % (tmp_path / "confdir"),
                "--set",
                "config=config.json",
            ],
            cwd=tmp_path,
            capture_output=True,
            timeout=60,
        )

        assert result.returncode == 1
        log = (tmp_path / "logs" / "misp-guard.log").read_text()
        assert "failed to load config file: invalid configuration: " in log

    @staticmethod
    def free_port(host: str = "127.0.0.1") -> int:
        with socket.socket() as s:
            s.bind((host, 0))
            return s.getsockname()[1]

    def start_mitmdump(self, tmp_path, port: int, *options: str):
        """
        Starts the TOE with its real command line and waits until it is
        initialized and listening.
        """
        process = subprocess.Popen(
            [
                self.mitmdump(),
                "-q",
                "-s",
                "mispguard.py",
                "--listen-host",
                "127.0.0.1",
                "-p",
                str(port),
                "--set",
                "confdir=%s" % (tmp_path / "confdir"),
                "--set",
                "config=config.json",
                *options,
            ],
            cwd=tmp_path,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        log_file = tmp_path / "logs" / "misp-guard.log"
        # mitmproxy may listen before the script is loaded, wait for both
        deadline = time.monotonic() + 30
        ready = False
        while not ready and time.monotonic() < deadline:
            time.sleep(0.1)
            if log_file.exists() and "MispGuard initialized" in log_file.read_text():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        ready = True
                except OSError:
                    pass
        if not ready:
            process.kill()
            process.wait(timeout=30)
        assert ready
        return process

    def test_command_line_mediates_the_traffic(self, tmp_path):
        """
        G-21: the TOE started with its real command line rejects a flow and
        stops with exit status 0 on SIGINT.
        """
        self.prepare_mitmdump(tmp_path)
        shutil.copy("./test/test_config.json", tmp_path / "config.json")
        port = self.free_port()

        process = self.start_mitmdump(tmp_path, port)
        log_file = tmp_path / "logs" / "misp-guard.log"
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % port})
            )
            with pytest.raises(urllib.error.HTTPError) as error:
                opener.open("http://unknown.example/events/view/1", timeout=10)
            assert error.value.code == 403
            assert error.value.read() == b"Forbidden"
        finally:
            process.send_signal(signal.SIGINT)
            returncode = process.wait(timeout=30)

        assert returncode == 0
        log = log_file.read_text()
        assert (
            "request blocked: [GET]/events/view/1 - source host 127.0.0.1 does not "
            "exist in instances hosts mapping - source: 127.0.0.1" in log
        )
        assert "MispGuard shutting down" in log
        assert "MispGuard unloaded while mitmproxy is running" not in log

    @staticmethod
    def start_upstream(pull_body: bytes, tls: Optional[ssl.SSLContext] = None):
        """
        Starts a destination on 127.0.0.2 that answers a POST (PUSH) with 200
        and a GET (PULL) with `pull_body`. Every request it receives is
        recorded as (method, path, body) in the returned list.
        """
        received = []

        class Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("content-length", 0))
                received.append(("POST", self.path, self.rfile.read(length)))
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"saved": true}')

            def do_GET(self):
                received.append(("GET", self.path, b""))
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(pull_body)))
                self.end_headers()
                self.wfile.write(pull_body)

        upstream = http.server.HTTPServer(("127.0.0.2", 0), Upstream)
        if tls is not None:
            upstream.socket = tls.wrap_socket(upstream.socket, server_side=True)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        return upstream, received

    @staticmethod
    def write_sync_config(tmp_path, upstream_port: int) -> None:
        """
        The source is the client address 127.0.0.1, the destination the
        upstream on 127.0.0.2, both with `tlp:red` blocked.
        """
        with open("./test/test_config.json", "r") as f:
            config = json.load(f)
        source = dict(config["instances"]["instance_1_1"])
        source.update(ip="127.0.0.1", host="source.local", port=upstream_port)
        destination = dict(config["instances"]["instance_1_2"])
        destination.update(
            ip="127.0.0.2",
            host="destination.local",
            port=upstream_port,
            compartment_id=source["compartment_id"],
        )
        destination["taxonomies_rules"] = {
            "required_taxonomies": [],
            "allowed_tags": {},
            "blocked_tags": ["tlp:red"],
        }
        config["instances"] = {"source": source, "destination": destination}
        (tmp_path / "config.json").write_text(json.dumps(config))

    def test_command_line_does_not_stream_bodies(self, tmp_path):
        """
        G-17: with `--set stream_large_bodies` on the real command line, large
        PUSH and PULL bodies are still buffered and inspected: an event with a
        blocked tag is not relayed in either direction.
        """
        self.prepare_mitmdump(tmp_path)
        event = {
            "Event": {
                "uuid": "11111111-1111-1111-1111-111111111111",
                "info": "large event " + "x" * 5000,
                "distribution": "1",
                "Tag": [{"name": "tlp:red"}],
                "Attribute": [],
            }
        }
        body = json.dumps(event).encode()
        upstream, received = self.start_upstream(body)
        upstream_port = upstream.server_address[1]
        self.write_sync_config(tmp_path, upstream_port)

        port = self.free_port()
        process = self.start_mitmdump(tmp_path, port, "--set", "stream_large_bodies=1k")
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % port})
            )
            url = "http://127.0.0.2:%d/events" % upstream_port

            # the URL is a fixed http:// URL of the test
            push = urllib.request.Request(  # noqa: S310
                url + "/add",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as error:
                opener.open(push, timeout=10)
            assert error.value.code == 403

            with pytest.raises(urllib.error.HTTPError) as error:
                opener.open(url + "/view/" + event["Event"]["uuid"], timeout=10)
            assert error.value.code == 403
            assert error.value.read() == b"Forbidden"
        finally:
            process.send_signal(signal.SIGINT)
            process.wait(timeout=30)
            upstream.shutdown()
            upstream.server_close()

        # the PUSH is rejected before the destination, the PULL after its response
        assert received == [("GET", "/events/view/" + event["Event"]["uuid"], b"")]
        log = (tmp_path / "logs" / "misp-guard.log").read_text()
        assert (
            "mitmproxy option stream_large_bodies set to None, "
            "streamed bodies are not inspected" in log
        )
        assert (
            "request blocked: [POST]/events/add - event has blocked tag: tlp:red" in log
        )
        assert (
            "request blocked: [GET]/events/view/%s - event has blocked tag: tlp:red"
            % event["Event"]["uuid"]
            in log
        )
        assert "empty message body" not in log

    @pytest.mark.asyncio
    @pytest.mark.parametrize("injected_in", ["path", "tag"])
    async def test_control_characters_are_removed_from_the_records(
        self, injected_in, caplog
    ):
        """
        G-22, O-06: the records of a flow carrying control characters in its
        path or in a tag stay one line each with the formatter of the TOE.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(mispguard.SafeFormatter(fmt="%(levelname)s - %(message)s"))
        mispguard.logger.addHandler(handler)

        forged = "\r\nINFO - request allowed: forged\x00\x1b[2J\t\x7f"
        path = "/events/add/metadata:1"
        event = self.fixture("test_event_non-blocked.json")
        event["Event"]["Tag"] = [{"name": "tlp:green"}, {"name": "tlp:amber"}]
        if injected_in == "path":
            path += forged
        else:
            event["Event"]["Tag"][1]["name"] += forged
        try:
            flow = self.http_flow(
                "instance1-comp1.com",
                path,
                method="POST",
                src="40.0.0.1",
                request=event,
            )
            self.evaluate(mg, flow)
        finally:
            mispguard.logger.removeHandler(handler)

        lines = stream.getvalue().splitlines()
        assert lines
        assert all(line.startswith(("INFO - ", "ERROR - ")) for line in lines)
        assert not [line for line in lines if line.startswith("INFO - request allowed")]
        sanitized = "INFO - request allowed: forged[2J"
        if injected_in == "path":
            # a path with a line break matches no mediated endpoint
            expected = (
                "ERROR - request blocked: [POST]/events/add/metadata:1%s - endpoint "
                "not allowed - source: 40.0.0.1 (instance_1_4)" % sanitized
            )
        else:
            expected = (
                "ERROR - request blocked: [POST]/events/add/metadata:1 - event has a "
                "non-allowed tag of required taxonomy tlp: tlp:amber%s - source: "
                "40.0.0.1 (instance_1_4)" % sanitized
            )
        assert expected in lines

    def test_sanitize_log_input(self):
        """G-22: every control character is removed, other characters are kept."""
        controls = "".join(chr(c) for c in range(0x20)) + "\x7f"
        assert mispguard.sanitize_log_input("a%sb é ü" % controls) == "ab é ü"

    def test_logging_configuration(self):
        """
        G-25: handlers of logging.yaml: records written to the file from the
        INFO level, daily rotation, one year kept, the formatter of the TOE.
        """
        handlers = logging.getLogger().handlers
        files = [h for h in handlers if isinstance(h, TimedRotatingFileHandler)]
        consoles = [
            h
            for h in handlers
            if type(h) is logging.StreamHandler and h.stream is sys.stdout
        ]
        assert len(files) == 1 and len(consoles) == 1
        file = files[0]

        assert file.level == logging.INFO
        assert file.when == "D"
        assert file.interval == 24 * 60 * 60
        assert file.backupCount == 365
        assert file.baseFilename == os.path.abspath("./logs/misp-guard.log")
        for handler in (file, consoles[0]):
            assert isinstance(handler.formatter, mispguard.SafeFormatter)

        record = logging.LogRecord(
            "mispguard",
            logging.ERROR,
            __file__,
            1,
            "request blocked: %s",
            ("a\nb",),
            None,
        )
        assert re.fullmatch(
            r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} - mispguard - ERROR - "
            r"request blocked: ab",
            file.format(record),
        )

    @pytest.mark.asyncio
    async def test_source_of_undeclared_and_non_http_flows(self, caplog):
        """G-24: the source suffix of an undeclared source and of non HTTP flows."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp1.com", "/servers/getVersion", src="99.9.9.9"
        )
        self.evaluate(mg, flow)
        messages = [r.getMessage() for r in caplog.records]
        assert (
            "request blocked: [GET]/servers/getVersion - source host 99.9.9.9 does "
            "not exist in instances hosts mapping - source: 99.9.9.9" in messages
        )

        for src, source in (
            ("10.0.0.1", "10.0.0.1 (instance_1_1)"),
            ("99.9.9.9", "99.9.9.9"),
        ):
            for make_flow, start in (
                (tflow.ttcpflow, mg.tcp_start),
                (tflow.tudpflow, mg.udp_start),
                (tflow.twebsocketflow, mg.websocket_start),
            ):
                caplog.clear()
                flow = make_flow()
                flow.client_conn.peername = (src, 22)
                start(flow)
                assert (
                    caplog.records[-1]
                    .getMessage()
                    .endswith("non HTTP traffic not allowed - source: %s" % source)
                )

        flow = tflow.ttcpflow()
        flow.server_conn.address = None
        mg.tcp_start(flow)
        assert (
            caplog.records[-1]
            .getMessage()
            .startswith("request blocked: [TCP]unknown - non HTTP traffic not allowed")
        )

    class FlakyMessage:
        """A message whose first change raises, to inject a fault."""

        def __init__(self):
            self.changes = 0
            self._content = b"data"
            self.dropped = False

        @property
        def content(self):
            return self._content

        @content.setter
        def content(self, value):
            self.changes += 1
            if self.changes == 1:
                raise RuntimeError("injected")
            self._content = value

        def drop(self):
            self.changes += 1
            if self.changes == 1:
                raise RuntimeError("injected")
            self.dropped = True

    @pytest.mark.parametrize("protocol", ["tcp", "udp"])
    def test_fail_closed_on_non_http_message_hooks(self, protocol, caplog):
        """G-26: a failing message hook still drops the content."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = getattr(tflow, "t%sflow" % protocol)()
        message = self.FlakyMessage()
        flow.messages.append(message)
        getattr(mg, "%s_message" % protocol)(flow)

        assert (
            "unexpected error in the %s_message hook, rejecting: "
            "RuntimeError('injected')" % protocol in caplog.text
        )
        assert message.content == b""

    def test_fail_closed_on_websocket_message_hook(self, caplog):
        """G-26: a failing WebSocket message hook still drops the message."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = tflow.twebsocketflow()
        message = self.FlakyMessage()
        flow.websocket.messages.append(message)
        mg.websocket_message(flow)

        assert (
            "unexpected error in the websocket_message hook, rejecting: "
            "RuntimeError('injected')" in caplog.text
        )
        assert message.dropped

    @pytest.mark.parametrize("hook", ["tcp_start", "udp_start", "websocket_start"])
    def test_fail_closed_on_non_http_start_hooks(self, hook, caplog, monkeypatch):
        """G-26: a failing start hook is recorded and does not raise."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        def broken(flow, protocol):
            raise RuntimeError("injected")

        monkeypatch.setattr(mg, "forbidden_connection", broken)
        flow = {"tcp_start": tflow.ttcpflow, "udp_start": tflow.tudpflow}.get(
            hook, tflow.twebsocketflow
        )()
        getattr(mg, hook)(flow)

        assert (
            "unexpected error in the %s hook, rejecting: RuntimeError('injected')"
            % hook
            in caplog.text
        )

    def test_failure_of_the_fail_secure_action_is_logged(self, caplog):
        """G-26: `failed to reject after an error in <hook>: <repr>`."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = tflow.ttcpflow()
        flow.messages.clear()
        mg.tcp_message(flow)

        assert (
            "failed to reject after an error in tcp_message: "
            "IndexError('list index out of range')" in caplog.text
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "change, reason",
        [
            (
                lambda e: e.__setitem__("Tag", [{"name": "TLP:RED"}]),
                "event has blocked tag: TLP:RED",
            ),
            (
                lambda e: e["Attribute"][0].__setitem__("type", "EMAIL"),
                "attribute with a blocked type: EMAIL",
            ),
            (
                lambda e: e.__setitem__(
                    "Object",
                    [{"name": "Person", "distribution": "5", "Attribute": []}],
                ),
                "object with a blocked type: Person",
            ),
            (
                lambda e: e.__setitem__(
                    "SharingGroup", {"uuid": "B9E656BA-B9C0-4506-83ED-7B54B43A57CB"}
                ),
                "event has blocked sharing group uuid: "
                "B9E656BA-B9C0-4506-83ED-7B54B43A57CB",
            ),
        ],
    )
    async def test_letter_case_insensitive_matching_on_instance_flows(
        self, change, reason, caplog
    ):
        """
        Tags, attribute types, object types and sharing group UUIDs are
        matched regardless of letter case on instance flows.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        event = self.fixture("test_event_non-blocked.json")
        change(event["Event"])
        flow = self.http_flow(
            "instance1-comp1.com",
            "/events/add/metadata:1",
            method="POST",
            request=event,
        )
        self.evaluate(mg, flow)

        self.assert_blocked(flow, caplog, reason, "20.0.0.2 (instance_2_2)")

    @pytest.mark.asyncio
    async def test_record_levels(self, caplog):
        """
        G-25: the level of the records: INFO for the allowed flows and the
        configuration, WARNING for the skipped X-UserOrgUUID check, ERROR for
        the rejections.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        event = self.fixture("test_event_xuserorguuid-blocked_sharing_group.json")
        event["Event"]["SharingGroup"]["SharingGroupServer"] = [{"all_orgs": True}]
        self.evaluate(
            mg,
            self.http_flow(
                "instance1-comp1.com",
                self.EVENT_VIEW_PATH,
                response=event,
                response_headers={
                    "X-UserOrgUUID": "8b9661a3-8544-4f8d-94be-cd7ebe87e922"
                },
            ),
        )
        self.evaluate(mg, self.http_flow("instance1-comp1.com", "/users"))

        levels = {}
        for record in caplog.records:
            for prefix in (
                "configuration loaded",
                "MispGuard initialized",
                "request allowed",
                "response allowed",
                "sharing group server with `all_orgs` flag found",
                "rejecting non allowed request",
                "request blocked",
            ):
                if record.getMessage().startswith(prefix):
                    levels[prefix] = record.levelname
        assert levels == {
            "configuration loaded": "INFO",
            "MispGuard initialized": "INFO",
            "request allowed": "INFO",
            "response allowed": "INFO",
            "sharing group server with `all_orgs` flag found": "WARNING",
            "rejecting non allowed request": "ERROR",
            "request blocked": "ERROR",
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "body, reason",
        [
            (b'{"event": {}}', "no `Event` property in request body"),
            (b"", "invalid JSON body"),
        ],
    )
    async def test_invalid_feed_event_body_is_blocked(self, body, reason, caplog):
        """G-10: a feed event without `Event` property, or with an empty body."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.feed_flow(
            "/doc/misp/feed-osint/1cc7bcb1-a0f0-4c2e-8c1c-b3e0b9f0a001.json"
        )
        flow.response.content = body
        self.evaluate(mg, flow)

        self.assert_blocked(flow, caplog, reason, "10.0.0.1 (instance_1_1)")

    @pytest.mark.parametrize("load", [load_pull_scenarios, load_push_scenarios])
    def test_scenario_names_are_unique(self, load):
        """
        A duplicated scenario name hides a duplicated or mislabelled scenario
        (ATE.md, O-02).
        """
        names = [scenario["name"] for scenario in load()]
        assert len(names) == len(set(names))

    @staticmethod
    def issue_certificate(name: str, ca=None, ip: Optional[str] = None):
        """
        Returns a (key, certificate) pair: a CA certificate when `ca` is None,
        else a server certificate for the address `ip` signed by `ca`.
        """
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        issuer_key, issuer = ca if ca else (key, None)
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer.subject if issuer else subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    issuer_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.BasicConstraints(ca=ca is None, path_length=None), critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=ca is None,
                    crl_sign=ca is None,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )
        if ca is not None:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]),
                critical=False,
            ).add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
        return key, builder.sign(issuer_key, hashes.SHA256())

    @staticmethod
    def pem(key=None, certificate=None) -> bytes:
        data = b""
        if key is not None:
            data += key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        return data + certificate.public_bytes(serialization.Encoding.PEM)

    @pytest.mark.parametrize("destination_trusted", [True, False])
    def test_command_line_intercepts_tls(self, destination_trusted, tmp_path):
        """
        G-21 (TLS): the TOE started as in AGD_PRE.md, with an interception
        certificate (`--certs *=cert.pem`) and the certificate of the
        destination in the trust store of mitmproxy, terminates the TLS
        connection of the source with the interception certificate, inspects
        the decrypted PUSH and PULL messages and relays the compliant ones over
        a verified TLS connection. When the destination certificate is not
        trusted, nothing is relayed.
        """
        self.prepare_mitmdump(tmp_path)
        interception_ca = self.issue_certificate("MISP Guard interception CA")
        interception = self.issue_certificate(
            "MISP Guard", interception_ca, "127.0.0.2"
        )
        destination_ca = self.issue_certificate("Destination CA")
        destination = self.issue_certificate("Destination", destination_ca, "127.0.0.2")
        (tmp_path / "cert.pem").write_bytes(self.pem(*interception))
        (tmp_path / "destination-ca.pem").write_bytes(self.pem(None, destination_ca[1]))
        (tmp_path / "destination.pem").write_bytes(self.pem(*destination))
        (tmp_path / "interception-ca.pem").write_bytes(
            self.pem(None, interception_ca[1])
        )

        blocked = {
            "Event": {
                "uuid": "22222222-2222-2222-2222-222222222222",
                "info": "blocked event",
                "distribution": "1",
                "Tag": [{"name": "tlp:red"}],
                "Attribute": [],
            }
        }
        compliant = {
            "Event": {
                "uuid": "33333333-3333-3333-3333-333333333333",
                "info": "compliant event",
                "distribution": "1",
                "Tag": [{"name": "tlp:green"}],
                "Attribute": [],
            }
        }
        upstream_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        upstream_tls.load_cert_chain(tmp_path / "destination.pem")
        upstream, received = self.start_upstream(
            json.dumps(blocked).encode(), upstream_tls
        )
        upstream_port = upstream.server_address[1]
        self.write_sync_config(tmp_path, upstream_port)

        options = ["--certs", "*=%s" % (tmp_path / "cert.pem")]
        if destination_trusted:
            options += [
                "--set",
                "ssl_verify_upstream_trusted_ca=%s" % (tmp_path / "destination-ca.pem"),
            ]
        port = self.free_port()
        process = self.start_mitmdump(tmp_path, port, *options)

        # the source trusts the interception certificate only
        source_tls = ssl.create_default_context(
            cafile=str(tmp_path / "interception-ca.pem")
        )

        def send(method: str, path: str, event: Optional[dict] = None):
            connection = http.client.HTTPSConnection(
                "127.0.0.1", port, context=source_tls, timeout=10
            )
            connection.set_tunnel("127.0.0.2", upstream_port)
            try:
                connection.connect()
                peer = connection.sock.getpeercert(binary_form=True)
                connection.request(
                    method,
                    path,
                    body=json.dumps(event).encode() if event else None,
                    headers={"Content-Type": "application/json"},
                )
                response = connection.getresponse()
                response.read()
                return response.status, peer
            finally:
                connection.close()

        try:
            status, peer = send("POST", "/events/add", blocked)
            assert status == 403
            assert peer == interception[1].public_bytes(serialization.Encoding.DER)

            status, _ = send("POST", "/events/add", compliant)
            assert status == (200 if destination_trusted else 502)

            status, _ = send("GET", "/events/view/" + blocked["Event"]["uuid"])
            assert status == (403 if destination_trusted else 502)
        finally:
            process.send_signal(signal.SIGINT)
            process.wait(timeout=30)
            upstream.shutdown()
            upstream.server_close()

        # untrusted destination: no request is relayed, only the TLS handshake
        # of mitmproxy reaches it
        assert received == (
            [
                ("POST", "/events/add", json.dumps(compliant).encode()),
                ("GET", "/events/view/" + blocked["Event"]["uuid"], b""),
            ]
            if destination_trusted
            else []
        )
        log = (tmp_path / "logs" / "misp-guard.log").read_text()
        assert (
            "request blocked: [POST]/events/add - event has blocked tag: tlp:red" in log
        )
        if destination_trusted:
            assert (
                "request blocked: [GET]/events/view/%s - event has blocked tag: tlp:red"
                % blocked["Event"]["uuid"]
                in log
            )

    @pytest.mark.parametrize(
        "hook, target, method, exception, reason",
        [
            (
                "request",
                "feed",
                "enrich_feed_flow",
                RuntimeError,
                "unexpected error, rejecting request",
            ),
            (
                "request",
                "allowlist",
                "src_instance_is_allowed",
                RuntimeError,
                "unexpected error, rejecting request",
            ),
            (
                "response",
                "feed",
                "enrich_feed_flow",
                RuntimeError,
                "unexpected error, rejecting response",
            ),
            (
                "response",
                "feed",
                "enrich_feed_flow",
                mispguard.ForbiddenException,
                "injected",
            ),
            (
                "response",
                "instance",
                "enrich_flow",
                mispguard.ForbiddenException,
                "injected",
            ),
            (
                "response",
                "allowlist",
                "src_instance_is_allowed",
                RuntimeError,
                "unexpected error, rejecting response",
            ),
        ],
        ids=[
            "request-feed",
            "request-allowlist",
            "response-feed",
            "response-feed-forbidden",
            "response-instance-forbidden",
            "response-allowlist",
        ],
    )
    def test_error_in_the_evaluation_rejects_the_flow(
        self, hook, target, method, exception, reason, caplog
    ):
        """
        An exception raised while a flow is evaluated is caught by the
        `except` clauses of the `request` and `response` hooks and rejects the
        flow (before the `fail_closed` decorator is reached).
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        def broken(*args, **kwargs):
            raise exception("injected")

        setattr(mg, method, broken)
        if target == "feed":
            flow = self.feed_flow("/doc/misp/feed-osint/manifest.json")
        elif target == "instance":
            flow = self.http_flow("instance1-comp1.com", self.EVENT_VIEW_PATH)
        else:
            flow = self.http_flow("www.dan.me.uk", "/torlist/?exit", src="10.0.0.1")
            assert flow.request.url == "http://www.dan.me.uk:443/torlist/?exit"
        getattr(mg, hook)(flow)

        self.assert_blocked(flow, caplog, reason)
        assert "unexpected error in the %s hook" % hook not in caplog.text

    @pytest.mark.asyncio
    async def test_compliant_analyst_data_at_every_level_is_allowed(self, caplog):
        """
        Notes, opinions and relationships that comply with the rules, attached
        to the event, to an attribute and to an object, are all checked and do
        not block the event.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        def analyst_data(fixture: str, kind: str) -> list:
            items = self.fixture(fixture)["Event"][kind]
            for item in items:
                item["distribution"] = "1"
            return items

        analyst = {
            "Note": analyst_data("test_event_note_blocked_distribution.json", "Note"),
            "Opinion": analyst_data(
                "test_event_opinion_blocked_distribution.json", "Opinion"
            ),
            "Relationship": analyst_data(
                "test_event_relationship_blocked_distribution.json", "Relationship"
            ),
        }
        event = self.fixture("test_event_non-blocked.json")
        attribute = event["Event"]["Attribute"][0]
        obj = {
            "id": "1",
            "name": "domain-ip",
            "uuid": "5d3e4b64-6c1d-4d4b-9f47-0d2f0e8b1a01",
            "distribution": "1",
            "sharing_group_id": "0",
            "Attribute": [dict(attribute, uuid="5d3e4b64-6c1d-4d4b-9f47-0d2f0e8b1a02")],
        }
        event["Event"]["Object"] = [obj]
        for element in (event["Event"], attribute, obj):
            element.update(json.loads(json.dumps(analyst)))

        flow = self.http_flow(
            "instance1-comp1.com", self.EVENT_VIEW_PATH, response=event
        )
        self.evaluate(mg, flow)

        self.assert_allowed(flow, caplog, "20.0.0.2 (instance_2_2)")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "servers, allowed",
        [
            ([False], False),
            ([False, True], True),
        ],
    )
    async def test_pull_XUserOrgUUID_servers_without_all_orgs(
        self, servers, allowed, caplog
    ):
        """
        G-09: a sharing group server without the `all_orgs` flag does not
        include the organisation, the next servers are still examined.
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        event = self.fixture("test_event_xuserorguuid-blocked_sharing_group.json")
        event["Event"]["SharingGroup"]["SharingGroupServer"] = [
            {"all_orgs": all_orgs, "server_id": str(i), "sharing_group_id": "1"}
            for i, all_orgs in enumerate(servers)
        ]
        flow = self.http_flow(
            "instance1-comp1.com",
            self.EVENT_VIEW_PATH,
            response=event,
            response_headers={"X-UserOrgUUID": "8b9661a3-8544-4f8d-94be-cd7ebe87e922"},
        )
        self.evaluate(mg, flow)

        if allowed:
            self.assert_allowed(flow, caplog, "20.0.0.2 (instance_2_2)")
        else:
            self.assert_blocked(
                flow,
                caplog,
                "user with organisation uuid: 8b9661a3-8544-4f8d-94be-cd7ebe87e922 "
                "(X-UserOrgUUID) not in sharing group",
            )

    @pytest.mark.asyncio
    async def test_pull_sightings_with_invalid_body_is_blocked(self, caplog):
        """G-10: a PULL of sightings whose response body is not JSON."""
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        flow = self.http_flow(
            "instance1-comp4.com",
            "/sightings/restSearch/event",
            method="POST",
            src="10.0.0.1",
            response=b"not json",
        )
        self.evaluate(mg, flow)

        self.assert_blocked(flow, caplog, "Expecting value: line 1 column 1 (char 0)")

    @pytest.mark.parametrize(
        "getter",
        [
            "get_feed_manifest_from_message",
            "get_shadow_attributes_from_message",
            "get_galaxy_cluster_from_message",
        ],
    )
    def test_streamed_message_body_is_rejected(self, getter):
        """
        G-17: a message whose body was streamed has no content, its rules
        cannot be checked (only reachable if the body is streamed).
        """
        mg = self.load_mispguard()
        message = tutils.tresp()
        message.content = None

        with pytest.raises(Exception, match="empty message body"):
            getattr(mg, getter)(message)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tags, reason",
        [
            (["tlp:amber"], None),
            (["type:osint"], "event is missing required taxonomy: tlp"),
        ],
    )
    async def test_required_taxonomy_without_allowed_tags(
        self, tags, reason, caplog, tmp_path
    ):
        """
        A required taxonomy without an `allowed_tags` entry accepts every tag
        of that taxonomy, but the event still needs one.
        """
        caplog.set_level("INFO")

        def mutate(config):
            for instance in config["instances"].values():
                instance["taxonomies_rules"]["required_taxonomies"] = ["tlp"]
                instance["taxonomies_rules"]["allowed_tags"] = {}

        mg = self.load_mispguard_with(tmp_path, mutate)
        event = self.fixture("test_event_non-blocked.json")
        event["Event"]["Tag"] = [{"name": tag} for tag in tags]
        flow = self.http_flow(
            "instance1-comp1.com", self.EVENT_VIEW_PATH, response=event
        )
        self.evaluate(mg, flow)

        if reason is None:
            self.assert_allowed(flow, caplog, "20.0.0.2 (instance_2_2)")
        else:
            self.assert_blocked(flow, caplog, reason)

    @pytest.mark.parametrize(
        "hook, target, reason",
        [
            ("request", "allowlist", "not allowed, rejecting request"),
            ("response", "allowlist", "not allowed, rejecting response"),
            ("response", "instance", "not allowed, rejecting response"),
            ("response", "feed", "unexpected feed response, rejecting response"),
        ],
    )
    def test_flow_not_allowed_by_any_check_is_rejected(
        self, hook, target, reason, caplog
    ):
        """
        Fail closed: when a check answers false instead of raising, or a feed
        response is of no known kind, the hook rejects the flow instead of
        returning without a decision (which would forward it).
        """
        caplog.set_level("INFO")
        mg = self.load_mispguard()

        if target == "feed":
            enrich_feed_flow = mg.enrich_feed_flow

            def unknown_kind(flow, feed):
                flow = enrich_feed_flow(flow, feed)
                flow.is_feed_manifest = flow.is_feed_event = False
                flow.is_feed_event_signature = flow.is_feed_cache = False
                return flow

            mg.enrich_feed_flow = unknown_kind
            flow = self.feed_flow(
                "/doc/misp/feed-osint/manifest.json",
                "./test/fixtures/test_feed_manifest.json",
            )
        elif target == "instance":
            mg.can_reach_compartment = lambda flow: False
            flow = self.http_flow("instance1-comp1.com", self.EVENT_VIEW_PATH)
        else:
            mg.src_instance_is_allowed = lambda flow: False
            flow = self.http_flow("www.dan.me.uk", "/torlist/?exit", src="10.0.0.1")
        getattr(mg, hook)(flow)

        self.assert_blocked(flow, caplog, reason)
        assert "allowed: [" not in caplog.text
