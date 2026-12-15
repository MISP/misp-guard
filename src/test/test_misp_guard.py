import json

import pytest
from mitmproxy import connection
from mitmproxy.http import Headers
from mitmproxy.proxy import server_hooks
from mitmproxy.test import taddons, tflow, tutils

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

        with taddons.context(mg) as tctx:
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
        # allowlisted flows are recorded like the other allowed flows (N18)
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
            "feed manifest" in caplog.text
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

    def test_no_config_file(self, caplog) -> mispguard.MispGuard:
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        caplog.set_level("INFO")

        with taddons.context(mg) as tctx:
            try:
                tctx.configure(mg, config="./test/not-found.json")
                self.tctx = tctx
            except SystemExit:
                assert (
                    "failed to load config file, use: `--set config=config.json`"
                    in caplog.text
                )

    def test_invalid_config_file(self, caplog) -> mispguard.MispGuard:
        mg = mispguard.MispGuard()
        self.addons.append(mg)
        caplog.set_level("INFO")

        with taddons.context(mg) as tctx:
            try:
                tctx.configure(mg, config="./test/fixtures/test_invalid_config.json")
                self.tctx = tctx
            except SystemExit:
                assert "failed to load config file: " in caplog.text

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
