"""
This script filters out MISP events based on a set of rules.
The rules are defined in a JSON file.
"""

import json
import logging
import logging.config
import re
from functools import lru_cache, wraps
from os.path import abspath, dirname, exists
from urllib.parse import urlparse

import yaml
from jsonschema import Draft202012Validator, ValidationError, validate
from mitmproxy import ctx, http, tcp, udp
from mitmproxy.proxy import server_hooks
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

with open("logging.yaml", "r") as f:
    yaml_config = yaml.safe_load(f.read())
    logging.config.dictConfig(yaml_config)


def sanitize_log_input(s: str) -> str:
    return re.sub(r"[\r\n\t\x00-\x1f\x7f]", "", s)


class SafeFormatter(logging.Formatter):
    def format(self, record):
        if record.args:
            record.args = tuple(sanitize_log_input(str(arg)) for arg in record.args)
        record.msg = sanitize_log_input(str(record.msg))
        return super().format(record)


for handler in logging.root.handlers:
    if isinstance(handler.formatter, logging.Formatter):
        old_format = handler.formatter._fmt
        handler.setFormatter(SafeFormatter(fmt=old_format))

logger = logging.getLogger(__name__)


class ForbiddenException(Exception):
    pass


class ConfigWatcher(FileSystemEventHandler):
    def __init__(self, addon):
        self.addon = addon

    def on_modified(self, event):
        self.schedule_reload(event.src_path)

    def on_moved(self, event):
        # editors often save a file by renaming a temporary copy over it
        self.schedule_reload(event.dest_path)

    def schedule_reload(self, path: str):
        # called in the thread of the watchdog observer: the reload is run in
        # the event loop of mitmproxy, where the hooks evaluating the flows
        # run, so that each hook evaluates a flow with a single configuration
        try:
            ctx.master.event_loop.call_soon_threadsafe(self.reload_if_changed, path)
        except Exception as e:
            logger.error(
                "failed to schedule the reload of the config file, keeping the previous configuration: %s"
                % str(e)
            )

    def reload_if_changed(self, path: str):
        if abspath(path) != abspath(ctx.options.config):
            return
        # watchdog does not catch the exceptions of a handler, one would stop
        # the watcher and the later changes would never be applied
        try:
            with open(ctx.options.config) as f:
                content = f.read()
        except OSError as e:
            logger.error(
                "failed to read config file %s, keeping the previous configuration: %s"
                % (ctx.options.config, str(e))
            )
            return
        # check if the config file was modified
        if self.addon.config_checksum != hash(content):
            logger.info(f"{ctx.options.config} modified, reloading addon...")
            self.addon.configure(True)


def fail_closed(hook):
    """
    Rejects the flow when a hook raises an unexpected exception. mitmproxy
    logs the exceptions raised by an addon hook and lets the flow continue,
    so an exception escaping a hook would forward the flow unevaluated.
    """

    @wraps(hook)
    def wrapper(self, data):
        try:
            return hook(self, data)
        except Exception as ex:
            logger.error(
                "unexpected error in the %s hook, rejecting: %s"
                % (hook.__name__, repr(ex))
            )
            self.reject_after_error(hook.__name__, data)

    return wrapper


class MISPHTTPFlow(http.HTTPFlow):
    src_compartment_id: str = None
    dst_compartment_id: str = None
    src_instance_id: str = None
    dst_instance_id: str = None
    is_event: bool = False
    is_shadow_attributes: bool = False
    is_event_index: bool = False
    is_pull: bool = False
    is_push: bool = False
    is_sighting: bool = False
    is_galaxy: bool = False
    is_analyst_data: bool = False
    is_analyst_data_minimal_index: bool = False
    is_analyst_note: bool = False
    is_analyst_opinion: bool = False
    is_analyst_relationship: bool = False
    feed_id: str = None
    feed_endpoint: dict = None
    is_feed: bool = False
    is_feed_manifest: bool = False
    is_feed_event: bool = False
    is_feed_event_signature: bool = False
    is_feed_cache: bool = False


class MispGuard:
    def __init__(self):
        # watchdog observer setup for config file changes, the directory of the
        # config file is scheduled once it is known, see `configure`
        self.config_watcher = ConfigWatcher(self)
        self.observer = Observer()
        self.observer.start()
        self.watched_dir = None

        self.config: dict = {}
        self.config_checksum = None
        self.allowed_endpoints = [
            {"regex": r"^\/servers\/getVersion$", "methods": ["GET"]},
            {"regex": r"^\/servers\/postTest$", "methods": ["POST"]},
            {"regex": r"^\/users\/view\/me\.json$", "methods": ["GET"]},
            {"regex": r"^\/events\/index$", "methods": ["POST"]},
            {"regex": r"^\/events\/filterEventIdsForPush$", "methods": ["POST"]},
            {"regex": r"^\/events\/view\/[\w\-]{36}$", "methods": ["HEAD"]},
            {"regex": r"^\/events\/add.*$", "methods": ["POST"]},
            {"regex": r"^\/events\/edit\/[\w\-]{36}.*$", "methods": ["POST"]},
            {
                "regex": r"^\/servers\/getAvailableSyncFilteringRules$",
                "methods": ["GET"],
            },
            {"regex": r"^\/events\/view.*$", "methods": ["GET"]},
            {"regex": r"^\/shadow_attributes\/index.*$", "methods": ["GET"]},
            {"regex": r"^\/galaxies/pushCluster$", "methods": ["POST"]},
            {"regex": r"^\/galaxy_clusters\/restSearch$", "methods": ["POST"]},
            {"regex": r"^\/galaxy_clusters\/view\/[\w\-]{36}$", "methods": ["GET"]},
            {"regex": r"^\/analyst_data\/indexMinimal$", "methods": ["POST"]},
            {
                "regex": r"^\/analyst_data\/index\/Note\/uuid\[\]\:[\w\-]{36}.json$",
                "methods": ["GET"],
            },
            {
                "regex": r"^\/analyst_data\/index\/Opinion\/uuid\[\]\:[\w\-]{36}.json$",
                "methods": ["GET"],
            },
            {
                "regex": r"^\/analyst_data\/index\/Relationship\/uuid\[\]\:[\w\-]{36}.json$",
                "methods": ["GET"],
            },
            {
                "regex": r"^\/analyst_data\/filterAnalystDataForPush$",
                "methods": ["POST"],
            },
            {
                "regex": r"^\/analyst_data\/pushAnalystData$",
                "methods": ["POST"],
            },
        ]
        # parsed `feeds` configuration, see `configure`
        self.feeds = []
        # endpoints allowed for `misp` type feeds, relative to the feed url,
        # `setting` names the feed setting that has to be enabled to allow the
        # endpoint
        self.misp_feed_endpoints = [
            {
                "regex": r"^\/manifest\.json$",
                "methods": ["GET"],
                "flag": "is_feed_manifest",
            },
            {
                "regex": r"^\/[\w\-]{36}\.json$",
                "methods": ["GET"],
                "flag": "is_feed_event",
            },
            {
                "regex": r"^\/[\w\-]{36}\.asc$",
                "methods": ["GET"],
                "flag": "is_feed_event_signature",
            },
            {
                "regex": r"^\/hashes\.csv$",
                "methods": ["GET"],
                "flag": "is_feed_cache",
                "setting": "allow_caching",
            },
        ]
        # endpoints only allowed if explicitly enabled in the destination
        # instance configuration
        self.conditional_endpoints = [
            {
                "regex": r"^\/users\/resetauthkey\/me$",
                "methods": ["POST"],
                "setting": "allow_sync_auth_key_refresh",
            },
            # sightings hold no data the filtering rules apply to, but they
            # disclose the sighting organisations
            {
                "regex": r"^\/sightings\/restSearch\/event$",
                "methods": ["POST"],
                "setting": "allow_sightings",
            },
            {
                "regex": r"^\/sightings\/bulkSaveSightings\/[\w\-]{36}$",
                "methods": ["POST"],
                "setting": "allow_sightings",
            },
            {
                "regex": r"^\/sightings\/filterSightingUuidsForPush\/[\w\-]{36}$",
                "methods": ["POST"],
                "setting": "allow_sightings",
            },
        ]

    # mitmproxy options that would relay traffic without presenting it to the
    # HTTP hooks: raw TCP/UDP, WebSockets and ignored hosts, or relay HTTP
    # bodies before the hooks inspect them: streamed bodies
    ENFORCED_PROXY_OPTIONS = {
        "rawtcp": False,
        "websocket": False,
        "tcp_hosts": [],
        "udp_hosts": [],
        "ignore_hosts": [],
        "allow_hosts": [],
        "stream_large_bodies": None,
    }

    # reason recorded when an option is reset, by default the option relays
    # non HTTP traffic
    ENFORCED_PROXY_OPTIONS_REASONS = {
        "stream_large_bodies": "streamed bodies are not inspected",
    }

    def enforce_proxy_options(self) -> bool:
        """
        Resets the mitmproxy options that would let non HTTP traffic or
        streamed HTTP bodies bypass the addon. Returns True if an option was
        changed, the change triggers a new `configure` call.
        """
        updates = {}
        for name, value in self.ENFORCED_PROXY_OPTIONS.items():
            if name not in ctx.options:
                continue
            current = getattr(ctx.options, name)
            if (list(current) if isinstance(value, list) else current) != value:
                reason = self.ENFORCED_PROXY_OPTIONS_REASONS.get(
                    name, "non HTTP traffic is not allowed"
                )
                logger.info("mitmproxy option %s set to %r, %s" % (name, value, reason))
                updates[name] = value

        if updates:
            ctx.options.update(**updates)
            return True

        return False

    def configure(self, updated):
        if self.enforce_proxy_options():
            return

        if ctx.options.config and exists(ctx.options.config):
            try:
                with open("config.schema.json", "r") as file:
                    schema = json.load(file)
                with open(ctx.options.config, "r") as file:
                    config_content = file.read()
                # the new configuration is only applied once it is fully
                # validated and parsed
                config = json.loads(config_content)

                validate(
                    instance=config,
                    schema=schema,
                    format_checker=Draft202012Validator.FORMAT_CHECKER,
                )

                # create instances_host_mapping dictionary
                config["instances_host_mapping"] = {}
                for instance_id, instance in config["instances"].items():
                    config["instances_host_mapping"][instance["host"]] = instance_id
                    config["instances_host_mapping"][instance["ip"]] = instance_id

                # parse the configured feeds urls into host, port and base path
                feeds = []
                for feed_id, feed in config.get("feeds", {}).items():
                    parsed_url = urlparse(feed["url"])
                    feeds.append(
                        {
                            "id": feed_id,
                            "type": feed["type"],
                            "host": parsed_url.hostname,
                            "port": parsed_url.port
                            or (443 if parsed_url.scheme == "https" else 80),
                            "path": parsed_url.path.rstrip("/"),
                        }
                    )

                # match the most specific feed base path first
                feeds.sort(key=lambda feed: len(feed["path"]), reverse=True)

            except ValidationError as e:
                # log only the failing value path and the error message, not
                # the schema
                error = "invalid configuration: %s (at: %s)" % (
                    e.message,
                    "/".join(str(p) for p in e.absolute_path) or "/",
                )
                if self.config:
                    logger.error(
                        "failed to reload config file, keeping the previous configuration: %s"
                        % error
                    )
                    return
                logger.error("failed to load config file: %s" % error)
                exit(1)
            except Exception as e:
                if self.config:
                    # a running guard keeps enforcing the last valid
                    # configuration instead of stopping
                    logger.error(
                        "failed to reload config file, keeping the previous configuration: %s"
                        % str(e)
                    )
                    return
                logger.error("failed to load config file: %s" % str(e))
                exit(1)

            # configure runs in the event loop of mitmproxy (at start-up, on
            # an option change, and on a reload scheduled by the watcher), no
            # hook evaluates a flow between these assignments
            self.config = config
            self.feeds = feeds
            self.config_checksum = hash(config_content)
            self.watch_config_dir()

            logger.info("configuration loaded")
            logger.info(json.dumps(self.config, indent=4))

        else:
            if self.config:
                logger.error(
                    "config file %s not found, keeping the previous configuration"
                    % ctx.options.config
                )
                return
            logger.error("failed to load config file, use: `--set config=config.json`")
            exit(1)
        logger.info("MispGuard initialized")

    def watch_config_dir(self):
        config_dir = dirname(abspath(ctx.options.config))
        if config_dir != self.watched_dir:
            self.observer.unschedule_all()
            self.observer.schedule(self.config_watcher, config_dir, recursive=False)
            self.watched_dir = config_dir

    def load(self, loader):
        loader.add_option("config", str, "", "MISP Guard configuration file")

    def done(self):
        # addon shutdown hook, stops the configuration file watcher
        logger.info("MispGuard shutting down")
        self.observer.stop()
        self.observer.join()
        self.stop_proxy_if_unloaded()

    def stop_proxy_if_unloaded(self):
        # mitmproxy also calls done when it unloads the addon without exiting,
        # e.g. when the script file is modified. A new version that fails to
        # load would leave mitmproxy forwarding every flow without the addon:
        # stop mitmproxy instead, MISP Guard has to be restarted.
        try:
            master = ctx.master
        except AttributeError:
            return
        if master.should_exit.is_set():
            return
        logger.error(
            "MispGuard unloaded while mitmproxy is running, stopping mitmproxy; "
            "restart MISP Guard to resume the traffic"
        )
        master.shutdown()

    @fail_closed
    def server_connect(self, data: server_hooks.ServerConnectionHookData):
        dst_host, dst_port = data.server.address

        if dst_host in self.config["allowlist"]["domains"]:
            logger.debug(f"domain {dst_host} was allowed by the allowlist")
            return None

        for feed in self.feeds:
            if dst_host == feed["host"] and dst_port == feed["port"]:
                logger.debug(f"host {dst_host} is a configured feed host")
                return None

        if dst_host in self.config["instances_host_mapping"]:
            dst_instance_id = self.config["instances_host_mapping"][dst_host]

            if dst_port == self.config["instances"][dst_instance_id]["port"]:
                return None
            else:
                logger.error(
                    f"destination port {dst_port} for host {dst_host} is not allowed"
                )

        data.server.error = "connection not allowed."

    @fail_closed
    def tcp_start(self, flow: tcp.TCPFlow) -> None:
        """
        Non HTTP traffic is not presented to the HTTP hooks. The proxy options
        enforced in `configure` prevent it from being relayed; these hooks are
        a second line of defence that records it and drops its content, as
        mitmproxy does not stop a killed TCP, UDP or WebSocket flow.
        """
        self.forbidden_connection(flow, "TCP")

    @fail_closed
    def tcp_message(self, flow: tcp.TCPFlow) -> None:
        flow.messages[-1].content = b""

    @fail_closed
    def udp_start(self, flow: udp.UDPFlow) -> None:
        self.forbidden_connection(flow, "UDP")

    @fail_closed
    def udp_message(self, flow: udp.UDPFlow) -> None:
        flow.messages[-1].content = b""

    @fail_closed
    def websocket_start(self, flow: http.HTTPFlow) -> None:
        self.forbidden_connection(flow, "WebSocket")

    @fail_closed
    def websocket_message(self, flow: http.HTTPFlow) -> None:
        flow.websocket.messages[-1].drop()

    def reject_after_error(self, hook: str, data) -> None:
        """
        Fail secure action of `fail_closed`, it must not raise.
        """
        try:
            if hook == "server_connect":
                data.server.error = "connection not allowed."
            elif hook in ("request", "response"):
                data.metadata["mispguard_blocked"] = True
                data.response = http.Response.make(
                    403, b"Forbidden", {"Content-Type": "text/plain"}
                )
                self.forbidden(data, "unexpected error, rejecting %s" % hook)
            elif hook in ("tcp_message", "udp_message"):
                data.messages[-1].content = b""
            elif hook == "websocket_message":
                data.websocket.messages[-1].drop()
        except Exception as ex:
            logger.error("failed to reject after an error in %s: %s" % (hook, repr(ex)))

    def forbidden_connection(self, flow, protocol: str) -> None:
        server = flow.server_conn.address
        logger.error(
            "request blocked: [%s]%s - non HTTP traffic not allowed - source: %s"
            % (
                protocol,
                "%s:%s" % server if server else "unknown",
                self.get_source(flow),
            )
        )

    @fail_closed
    def request(self, flow: http.HTTPFlow) -> None:
        feed = self.get_feed(flow)
        if feed is not None:
            try:
                flow = self.enrich_feed_flow(flow, feed)
                if self.is_allowed_feed_endpoint(flow):
                    self.process_feed_request(flow)
                    return self.allowed(flow, "request")
            except ForbiddenException as ex:
                logger.error(ex)
                return self.forbidden(flow, str(ex))
            except Exception as ex:
                logger.error(ex)
                return self.forbidden(flow, "unexpected error, rejecting request")

            logger.error("rejecting non allowed feed request to %s" % flow.request.path)
            return self.forbidden(flow)

        if not (self.url_is_allowed(flow) or self.domain_is_allowed(flow)):
            try:
                flow = self.enrich_flow(flow)
                if (
                    self.can_reach_compartment(flow)
                    and self.can_reach_dst_host_port(flow)
                    and (
                        self.is_allowed_endpoint(flow.request.method, flow.request.path)
                        or self.is_allowed_conditional_endpoint(flow)
                    )
                ):
                    self.process_request(flow)
                    return self.allowed(flow, "request")
            except ForbiddenException as ex:
                logger.error(ex)
                return self.forbidden(flow, str(ex))
            except Exception as ex:
                logger.error(ex)
                return self.forbidden(flow, "unexpected error, rejecting request")

            # filter out requests to the allowed endpoints
            logger.error("rejecting non allowed request to %s" % flow.request.path)
            return self.forbidden(flow)
        else:
            try:
                if self.src_instance_is_allowed(flow):
                    logger.info(
                        "request from allowed url - skipping further processing"
                    )
                    return self.allowed(flow, "request")
            except ForbiddenException as ex:
                logger.error(ex)
                return self.forbidden(flow, str(ex))
            except Exception as ex:
                logger.error(ex)
                return self.forbidden(flow, "unexpected error, rejecting request")

            # fail closed: a flow that no check allowed is rejected
            return self.forbidden(flow, "not allowed, rejecting request")

    @fail_closed
    def response(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("mispguard_blocked"):
            # the response is the 403 set by the TOE when it rejected the
            # request, the rejection is already recorded
            return
        feed = self.get_feed(flow)
        if feed is not None:
            try:
                flow = self.enrich_feed_flow(flow, feed)
                if self.is_allowed_feed_endpoint(flow):
                    self.process_feed_response(flow)
                    return self.allowed(flow, "response")
            except ForbiddenException as ex:
                logger.error(ex)
                return self.forbidden(flow, str(ex))
            except Exception as ex:
                logger.error(ex)
                return self.forbidden(flow, "unexpected error, rejecting response")

            logger.error(
                "rejecting non allowed feed response from %s" % flow.request.path
            )
            return self.forbidden(flow)

        if not (self.url_is_allowed(flow) or self.domain_is_allowed(flow)):
            try:
                flow = self.enrich_flow(flow)
                if self.can_reach_compartment(flow) and self.can_reach_dst_host_port(
                    flow
                ):
                    self.process_response(flow)
                    return self.allowed(flow, "response")
            except ForbiddenException as ex:
                logger.error(ex)
                return self.forbidden(flow, str(ex))
            except Exception as ex:
                logger.error(ex)
                return self.forbidden(flow, "unexpected error, rejecting response")

            # fail closed: a flow that no check allowed is rejected
            return self.forbidden(flow, "not allowed, rejecting response")
        else:
            try:
                if self.src_instance_is_allowed(flow):
                    logger.info(
                        "response from allowed url - skipping further processing"
                    )
                    return self.allowed(flow, "response")
            except ForbiddenException as ex:
                logger.error(ex)
                return self.forbidden(flow, str(ex))
            except Exception as ex:
                logger.error(ex)
                return self.forbidden(flow, "unexpected error, rejecting response")

            # fail closed: a flow that no check allowed is rejected
            return self.forbidden(flow, "not allowed, rejecting response")

    def url_is_allowed(self, flow: http.HTTPFlow) -> bool:
        if flow.request.url in self.config["allowlist"]["urls"]:
            logger.info(f"url {flow.request.url} was allowed by the allowlist")
            return True
        else:
            return False

    def domain_is_allowed(self, flow: http.HTTPFlow) -> bool:
        if flow.request.host in self.config["allowlist"]["domains"]:
            logger.info(f"domain {flow.request.host} was allowed by the allowlist")
            return True
        else:
            return False

    def get_feed(self, flow: http.HTTPFlow) -> dict:
        """
        Returns the configured feed matching the request host, port and base
        path, `None` if the request does not target a configured feed.
        """
        for feed in self.feeds:
            if (
                flow.request.host == feed["host"]
                and flow.request.port == feed["port"]
                and flow.request.path.startswith(feed["path"] + "/")
            ):
                return feed

        return None

    def enrich_feed_flow(self, flow: http.HTTPFlow, feed: dict) -> MISPHTTPFlow:
        logger.debug("enriching feed http flow")
        flow.__class__ = MISPHTTPFlow
        flow.src_instance_id = self.get_src_instance_id(flow)
        flow.feed_id = feed["id"]
        flow.is_feed = True

        # the feed endpoints are relative to the configured feed url
        relative_path = flow.request.path[len(feed["path"]) :]

        for endpoint in self.misp_feed_endpoints:
            if (
                re.match(endpoint["regex"], relative_path)
                and flow.request.method in endpoint["methods"]
            ):
                setattr(flow, endpoint["flag"], True)
                flow.feed_endpoint = endpoint
                break

        return flow

    def is_allowed_feed_endpoint(self, flow: MISPHTTPFlow) -> bool:
        if flow.feed_endpoint is None:
            return False

        setting = flow.feed_endpoint.get("setting")
        if setting is not None and not self.config["feeds"][flow.feed_id].get(
            setting, False
        ):
            logger.error(
                "endpoint %s is not enabled for the `%s` feed, set `%s: true` to allow it"
                % (flow.request.path, flow.feed_id, setting)
            )
            return False

        return True

    def enrich_flow(self, flow: http.HTTPFlow) -> MISPHTTPFlow:
        logger.debug("enriching http flow")
        flow.__class__ = MISPHTTPFlow
        flow.src_instance_id = self.get_src_instance_id(flow)
        flow.dst_instance_id = self.get_dst_instance_id(flow)
        flow.src_compartment_id = self.config["instances"][flow.src_instance_id][
            "compartment_id"
        ]
        flow.dst_compartment_id = self.config["instances"][flow.dst_instance_id][
            "compartment_id"
        ]

        if "/events/view" in flow.request.path:
            flow.is_pull = True
            flow.is_event = True

        if "/shadow_attributes/index" in flow.request.path:
            flow.is_pull = True
            flow.is_shadow_attributes = True

        if "/events/add" in flow.request.path or "/events/edit" in flow.request.path:
            flow.is_push = True
            flow.is_event = True

        if "/events/index" in flow.request.path:
            flow.is_push = True
            flow.is_event_index = True

        if "/galaxies/pushCluster" in flow.request.path:
            flow.is_push = True
            flow.is_galaxy = True

        if (
            "/galaxy_clusters/restSearch" in flow.request.path
            or "/galaxy_clusters/view" in flow.request.path
        ):
            flow.is_pull = True
            flow.is_galaxy = True

        if "/sightings/restSearch/event" in flow.request.path:
            flow.is_pull = True
            flow.is_sighting = True

        if "/sightings/bulkSaveSightings" in flow.request.path:
            flow.is_push = True
            flow.is_sighting = True

        if "/analyst_data/indexMinimal" in flow.request.path:
            flow.is_pull = True
            flow.is_analyst_data = True
            flow.is_analyst_data_minimal_index = True

        if "/analyst_data/index/Note/" in flow.request.path:
            flow.is_pull = True
            flow.is_analyst_data = True
            flow.is_analyst_note = True

        if "/analyst_data/index/Opinion/" in flow.request.path:
            flow.is_pull = True
            flow.is_analyst_data = True
            flow.is_analyst_opinion = True

        if "/analyst_data/index/Relationship/" in flow.request.path:
            flow.is_pull = True
            flow.is_analyst_data = True
            flow.is_analyst_relationship = True

        if "/analyst_data/filterAnalystDataForPush" in flow.request.path:
            flow.is_push = True
            flow.is_analyst_data = True
            flow.is_analyst_data_minimal_index = True

        if "/analyst_data/pushAnalystData" in flow.request.path:
            flow.is_push = True
            flow.is_analyst_data = True

        return flow

    def process_request(self, flow: MISPHTTPFlow) -> None:
        logger.debug("processing request")
        logger.info(
            "received request - [%s]%s" % (flow.request.method, flow.request.path)
        )

        if flow.is_push and flow.is_event:
            try:
                event = self.get_event_from_message(flow.request)
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            # process block rules
            rules = self.get_rules(flow)
            return self.process_event(rules, event, flow)

        if flow.is_push and flow.is_event_index:
            params = flow.request.json()

            if (
                "minimal" not in params
                or params["minimal"] != 1
                or "published" not in params
                or params["published"] != 1
            ):
                raise ForbiddenException(
                    "{'minimal': 1, 'published': 1} is required for /events/index requests"
                )

        if flow.is_push and flow.is_galaxy:
            try:
                galaxy = flow.request.json()
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            rules = self.get_rules(flow)
            return self.process_galaxy_clusters(rules, galaxy, flow)

        if flow.is_pull and "/galaxy_clusters/restSearch" in flow.request.path:
            params = flow.request.json()
            if (
                "minimal" not in params
                or params["minimal"] != 1
                or "published" not in params
                or params["published"] != 1
            ):
                raise ForbiddenException(
                    "{'minimal': 1, 'published': 1} is required for /galaxy_clusters/restSearch requests"
                )

        if flow.is_push and flow.is_sighting:
            try:
                sightings = flow.request.json()
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            rules = self.get_rules(flow)
            return self.process_sightings(rules, sightings, flow)

        if (
            flow.is_push
            and flow.is_analyst_data
            and not flow.is_analyst_data_minimal_index
        ):
            try:
                analyst_data = flow.request.json()
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            rules = self.get_rules(flow)
            return self.process_analyst_data(rules, [analyst_data], flow)

    def process_feed_request(self, flow: MISPHTTPFlow) -> None:
        logger.debug("processing feed request")
        logger.info(
            "received feed request - [%s]%s" % (flow.request.method, flow.request.path)
        )

        # feed fetches are plain GET requests, the rules are checked on the
        # responses
        return None

    def process_feed_response(self, flow: MISPHTTPFlow) -> None:
        logger.debug("processing feed response")

        if 200 < flow.response.status_code < 300:
            # a successful response other than 200 (e.g. 203, 206) may still be
            # ingested by MISP, its content cannot be evaluated reliably
            return self.forbidden(
                flow,
                "unexpected feed response status code %d" % flow.response.status_code,
            )

        if flow.response.status_code != 200:
            logger.debug(
                "feed response with status code %d carries no event data, passthrough"
                % flow.response.status_code
            )
            return None  # passthrough

        if flow.is_feed_event_signature:
            # the signature of a protected event holds no event data, and the
            # event it signs is passed through untouched or rejected as a whole
            logger.info(
                "`%s` feed event signature response, passthrough" % flow.feed_id
            )
            return None  # passthrough

        if flow.is_feed_cache:
            # the feed cache only holds the hashes of the attribute values and
            # the uuid of the event they belong to, there is nothing to check
            logger.info("`%s` feed cache response, passthrough" % flow.feed_id)
            return None  # passthrough

        rules = self.get_feed_rules(flow)

        if flow.is_feed_manifest:
            try:
                manifest = self.get_feed_manifest_from_message(flow.response)
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            return self.process_feed_manifest(rules, manifest, flow)

        if flow.is_feed_event:
            try:
                event = self.get_event_from_message(flow.response)
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            return self.process_event(rules, event, flow)

        # fail closed: every allowed feed endpoint is handled above
        return self.forbidden(flow, "unexpected feed response, rejecting response")

    def process_feed_manifest(
        self, rules: dict, manifest: dict, flow: MISPHTTPFlow
    ) -> None:
        """
        The feed manifest holds the metadata (tags, ...) of every event of the
        feed, the events matching a block rule are removed from it so they are
        never fetched.
        """
        logger.debug("processing feed manifest")

        allowed_events = {}
        for event_uuid, event_metadata in manifest.items():
            try:
                self.check_event_level_rules(rules, {"Event": event_metadata})
                allowed_events[event_uuid] = event_metadata
            except ForbiddenException as ex:
                logger.info(
                    "event %s removed from the `%s` feed manifest - %s"
                    % (event_uuid, flow.feed_id, ex)
                )

        blocked_events = len(manifest) - len(allowed_events)
        if blocked_events > 0:
            logger.info(
                "%d of %d events removed from the `%s` feed manifest"
                % (blocked_events, len(manifest), flow.feed_id)
            )
            flow.response.text = json.dumps(allowed_events)

        return None

    def process_response(self, flow: MISPHTTPFlow) -> None:
        logger.debug("processing response")

        if flow.is_pull and flow.is_event and flow.request.method == "HEAD":
            logger.debug("pull request [HEAD]/events/view passthrough")
            return None  # passthrough

        if flow.is_pull and flow.is_event and flow.request.method != "POST":
            if flow.request.content is None:
                return self.forbidden(flow, "empty request body")

            try:
                event = self.get_event_from_message(flow.response)
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            rules = self.get_rules(flow)

            # check flow has a header with the user org UUID
            # `Security.user_org_uuid_in_response_header` setting in MISP
            if flow.response.headers.get("X-UserOrgUUID") is not None:
                logger.debug("Checking the X-UserOrgUUID header in the response")
                rules["X-UserOrgUUID"] = flow.response.headers.get("X-UserOrgUUID")

            return self.process_event(rules, event, flow)

        if flow.is_pull and flow.is_shadow_attributes:
            try:
                shadow_attributes = []
                shadow_attributes_aux = self.get_shadow_attributes_from_message(
                    flow.response
                )
                for shadow_attribute in shadow_attributes_aux:
                    shadow_attributes.append(shadow_attribute["ShadowAttribute"])
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            rules = self.get_rules(flow)
            return self.process_shadow_attributes(rules, shadow_attributes, flow)

        if (
            flow.is_pull
            and flow.is_galaxy
            and "/galaxy_clusters/view" in flow.request.path
        ):
            try:
                galaxy_cluster = self.get_galaxy_cluster_from_message(flow.response)
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            rules = self.get_rules(flow)
            return self.process_galaxy_clusters(rules, [galaxy_cluster], flow)

        if flow.is_pull and flow.is_sighting:
            try:
                sightings = flow.response.json()
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            rules = self.get_rules(flow)
            return self.process_sightings(rules, sightings, flow)

        if (
            flow.is_pull
            and flow.is_analyst_data
            and not flow.is_analyst_data_minimal_index
        ):
            try:
                analyst_data = flow.response.json()
            except Exception as ex:
                return self.forbidden(flow, str(ex))

            rules = self.get_rules(flow)
            return self.process_analyst_data(rules, analyst_data, flow)

    def get_rules(self, flow: MISPHTTPFlow) -> dict:
        logger.debug("getting misp-guard instance rules")
        rules = {}
        if flow.is_push:
            rules = self.config["instances"][flow.src_instance_id]
        if flow.is_pull:
            rules = self.config["instances"][flow.dst_instance_id]

        # return a per-flow copy, flow-scoped data (e.g. the X-UserOrgUUID
        # response header) must never be written back to the shared config
        return dict(rules)

    def get_feed_rules(self, flow: MISPHTTPFlow) -> dict:
        logger.debug("getting misp-guard feed rules")

        return self.config["feeds"][flow.feed_id]

    def process_event(self, rules: dict, event: dict, flow: MISPHTTPFlow) -> None:
        logger.debug("processing event: %s" % event["Event"]["info"])

        try:
            self.check_event_level_rules(rules, event)
            # feed events do not always carry every property
            self.check_attribute_level_rules(
                rules, event["Event"].get("Attribute", []), True
            )
            self.check_object_level_rules(rules, event["Event"].get("Object", []), True)

        except ForbiddenException as ex:
            return self.forbidden(flow, str(ex))

    def process_shadow_attributes(
        self, rules: dict, shadow_attributes: dict, flow: MISPHTTPFlow
    ) -> None:
        logger.debug("processing shadow attributes")

        try:
            self.check_attribute_level_rules(rules, shadow_attributes)
        except ForbiddenException as ex:
            return self.forbidden(flow, str(ex))

    def process_galaxy_clusters(
        self, rules: dict, galaxy_clusters: dict, flow: MISPHTTPFlow
    ) -> None:
        logger.debug("processing galaxy clusters")

        for galaxy_cluster in galaxy_clusters:
            try:
                self.check_blocked_galaxy_distribution_levels(
                    rules["blocked_distribution_levels"], galaxy_cluster
                )
            except ForbiddenException as ex:
                return self.forbidden(flow, str(ex))

    def process_sightings(
        self, rules: dict, sightings: dict, flow: MISPHTTPFlow
    ) -> None:
        logger.debug("processing sighting")

        try:
            # no rules for sightings, they are only allowed towards the
            # instances with the `allow_sightings` setting enabled
            return None
        except ForbiddenException as ex:
            return self.forbidden(flow, str(ex))

    def process_analyst_data(
        self, rules: dict, analyst_data: dict, flow: MISPHTTPFlow
    ) -> None:
        logger.debug("processing analyst data")

        for elem in analyst_data:
            try:
                if "Note" in elem:
                    self.check_analyst_data_rules(rules, elem["Note"])

                if "Opinion" in elem:
                    self.check_analyst_data_rules(rules, elem["Opinion"])

                if "Relationship" in elem:
                    self.check_analyst_relationship_rules(rules, elem["Relationship"])
            except ForbiddenException as ex:
                return self.forbidden(flow, str(ex))

        return None

    def check_event_level_rules(self, rules: dict, event: dict) -> None:
        logger.debug("checking event level rules")

        self.check_blocked_event_tags(rules["taxonomies_rules"], event)
        self.check_event_required_taxonomies(rules["taxonomies_rules"], event)
        self.check_blocked_event_distribution_levels(
            rules["blocked_distribution_levels"], event
        )
        self.check_blocked_event_report_rules(rules, event)

        self.check_event_sharing_groups_rules(rules, event)

        if "Note" in event["Event"]:
            for note in event["Event"]["Note"]:
                self.check_analyst_data_rules(rules, note)

        if "Opinion" in event["Event"]:
            for opinion in event["Event"]["Opinion"]:
                self.check_analyst_data_rules(rules, opinion)

        if "Relationship" in event["Event"]:
            for relationship in event["Event"]["Relationship"]:
                self.check_analyst_relationship_rules(rules, relationship)

    def check_attribute_level_rules(
        self, rules: dict, attributes: dict, inherit_event_taxonomies: bool = False
    ) -> None:
        logger.debug("checking attribute level rules")
        for attribute in attributes:
            self.check_blocked_attribute_categories(
                rules["blocked_attribute_categories"], attribute
            )
            self.check_blocked_attribute_types(
                rules["blocked_attribute_types"], attribute
            )
            self.check_blocked_attribute_distribution_levels(
                rules["blocked_distribution_levels"], attribute
            )
            self.check_blocked_attribute_tags(rules["taxonomies_rules"], attribute)
            self.check_attribute_required_taxonomies(
                rules["taxonomies_rules"], attribute, inherit_event_taxonomies
            )
            self.check_attribute_sharing_groups_rules(rules, attribute)

            if "ShadowAttribute" in attribute:
                self.check_attribute_level_rules(
                    rules, attribute["ShadowAttribute"], inherit_event_taxonomies
                )

            if "Note" in attribute:
                for note in attribute["Note"]:
                    self.check_analyst_data_rules(rules, note)

            if "Opinion" in attribute:
                for opinion in attribute["Opinion"]:
                    self.check_analyst_data_rules(rules, opinion)

            if "Relationship" in attribute:
                for relationship in attribute["Relationship"]:
                    self.check_analyst_relationship_rules(rules, relationship)

    def check_object_level_rules(
        self, rules: dict, objects: dict, inherit_event_taxonomies: bool = False
    ) -> None:
        for object in objects:
            self.check_blocked_object_distribution_levels(
                rules["blocked_distribution_levels"], object
            )

            self.check_object_sharing_groups_rules(rules, object)
            self.check_blocked_object_types(rules["blocked_object_types"], object)
            self.check_attribute_level_rules(
                rules, object["Attribute"], inherit_event_taxonomies
            )

            if "Note" in object:
                for note in object["Note"]:
                    self.check_analyst_data_rules(rules, note)

            if "Opinion" in object:
                for opinion in object["Opinion"]:
                    self.check_analyst_data_rules(rules, opinion)

            if "Relationship" in object:
                for relationship in object["Relationship"]:
                    self.check_analyst_relationship_rules(rules, relationship)

    def check_analyst_data_rules(self, rules: dict, analyst_data: dict) -> None:
        self.check_blocked_analyst_data_distribution_levels(
            rules["blocked_distribution_levels"], analyst_data
        )
        # MISP does not provide sharing group UUIDs for analyst data, the
        # blocked_sharing_groups_uuids rule does not apply to them

    def check_analyst_relationship_rules(
        self, rules: dict, analyst_relationship: dict
    ) -> None:
        self.check_blocked_analyst_data_distribution_levels(
            rules["blocked_distribution_levels"], analyst_relationship
        )

        if analyst_relationship["related_object_type"] == "Event":
            self.check_event_level_rules(rules, analyst_relationship["related_object"])

        if analyst_relationship["related_object_type"] == "Object":
            self.check_object_level_rules(
                rules, [analyst_relationship["related_object"]["Object"]]
            )

        if analyst_relationship["related_object_type"] == "Attribute":
            self.check_attribute_level_rules(
                rules, [analyst_relationship["related_object"]["Attribute"]]
            )

        if analyst_relationship["related_object_type"] == "GalaxyCluster":
            self.check_blocked_galaxy_distribution_levels(
                rules["blocked_distribution_levels"],
                analyst_relationship["related_object"],
            )

        if analyst_relationship["related_object_type"] == "Note":
            self.check_analyst_data_rules(rules, analyst_relationship["related_object"])

        if analyst_relationship["related_object_type"] == "Opinion":
            self.check_analyst_data_rules(rules, analyst_relationship["related_object"])

        if analyst_relationship["related_object_type"] == "Relationship":
            self.check_analyst_relationship_rules(
                rules, analyst_relationship["related_object"]
            )

        # MISP does not provide sharing group UUIDs for analyst data, the
        # blocked_sharing_groups_uuids rule does not apply to them

    def check_event_required_taxonomies(
        self, taxonomies_rules: dict, event: dict
    ) -> None:
        logger.debug("checking required event taxonomies")

        if len(taxonomies_rules["required_taxonomies"]) == 0:
            return True

        if "Tag" not in event["Event"]:
            raise ForbiddenException("event is missing required taxonomies")

        for required_taxonomy in taxonomies_rules["required_taxonomies"]:
            logger.debug("checking required taxonomy: %s" % required_taxonomy)
            allowed_tags = taxonomies_rules["allowed_tags"].get(required_taxonomy, [])

            self.check_required_taxonomy_exists(
                required_taxonomy, event["Event"]["Tag"], allowed_tags
            )
            self.check_required_taxonomy_tags_allowed(
                required_taxonomy, event["Event"]["Tag"], allowed_tags
            )

        return True

    def check_attribute_required_taxonomies(
        self,
        taxonomies_rules: dict,
        attribute: dict,
        inherit_event_taxonomies: bool = False,
    ) -> None:
        """
        `inherit_event_taxonomies` is set when the attribute belongs to an event
        whose required taxonomies were already checked, an attribute without a
        tag of a required taxonomy then inherits the one of its event.
        """
        logger.debug("checking required attribute taxonomies")
        if len(taxonomies_rules["required_taxonomies"]) == 0:
            return True

        if "Tag" not in attribute and not inherit_event_taxonomies:
            raise ForbiddenException("attribute is missing required taxonomies")

        tags = attribute.get("Tag", [])
        for required_taxonomy in taxonomies_rules["required_taxonomies"]:
            logger.debug("checking required taxonomy: %s" % required_taxonomy)
            allowed_tags = taxonomies_rules["allowed_tags"].get(required_taxonomy, [])

            # the event already holds an allowed tag of the required taxonomy,
            # only the tags the attribute does hold have to be allowed
            if not inherit_event_taxonomies:
                self.check_required_taxonomy_exists(
                    required_taxonomy, tags, allowed_tags, "attribute"
                )
            self.check_required_taxonomy_tags_allowed(
                required_taxonomy, tags, allowed_tags, "attribute"
            )

        return True

    def check_required_taxonomy_exists(
        self,
        required_taxonomy: str,
        tags: list,
        allowed_tags: list = [],
        entity: str = "event",
    ) -> bool:
        for tag in tags:
            if tag["name"].lower().startswith(required_taxonomy.lower() + ":"):
                # if there are allowed tags, check if the tag is allowed
                # otherwise any tag of this taxonomy is ok
                if len(allowed_tags) == 0 or tag["name"].lower() in [
                    allowed_tag.lower() for allowed_tag in allowed_tags
                ]:
                    return True

        raise ForbiddenException(
            "%s is missing required taxonomy: %s" % (entity, required_taxonomy)
        )

    def check_required_taxonomy_tags_allowed(
        self,
        required_taxonomy: str,
        tags: list,
        allowed_tags: list = [],
        entity: str = "event",
    ) -> bool:
        # every tag of a required taxonomy has to be allowed, not only one
        if len(allowed_tags) == 0:
            return True

        for tag in tags:
            if tag["name"].lower().startswith(required_taxonomy.lower() + ":") and tag[
                "name"
            ].lower() not in [allowed_tag.lower() for allowed_tag in allowed_tags]:
                raise ForbiddenException(
                    "%s has a non-allowed tag of required taxonomy %s: %s"
                    % (entity, required_taxonomy, tag["name"])
                )

        return True

    def check_blocked_event_tags(self, taxonomies_rules: dict, event: dict) -> None:
        if "Tag" in event["Event"]:
            for tag in event["Event"]["Tag"]:
                if tag["name"].lower() in [
                    blocked_tag.lower()
                    for blocked_tag in taxonomies_rules["blocked_tags"]
                ]:
                    raise ForbiddenException("event has blocked tag: %s" % tag["name"])

    def check_blocked_event_distribution_levels(
        self, blocked_distribution_levels: list, event: dict
    ) -> None:
        if (
            "distribution" in event["Event"]
            and str(event["Event"]["distribution"]) in blocked_distribution_levels
        ):
            raise ForbiddenException(
                "event has blocked distribution level: %s"
                % event["Event"]["distribution"]
            )

    def check_blocked_event_sharing_groups_uuids(
        self, blocked_sharing_groups_uuids: list, event: dict
    ) -> None:
        if blocked_sharing_groups_uuids and "SharingGroup" in event["Event"]:
            if event["Event"]["SharingGroup"]["uuid"].lower() in [
                blocked_sharing_groups_uuid.lower()
                for blocked_sharing_groups_uuid in blocked_sharing_groups_uuids
            ]:
                raise ForbiddenException(
                    "event has blocked sharing group uuid: %s"
                    % event["Event"]["SharingGroup"]["uuid"]
                )

    def check_blocked_event_report_distribution_levels(
        self, blocked_distribution_levels: list, report: dict
    ) -> None:
        if (
            "distribution" in report
            and str(report["distribution"]) in blocked_distribution_levels
        ):
            raise ForbiddenException(
                "event report has blocked distribution level: %s"
                % report["distribution"]
            )

    def check_blocked_event_report_rules(self, rules: dict, event: dict) -> None:
        if "EventReport" in event["Event"]:
            for report in event["Event"]["EventReport"]:
                self.check_blocked_event_report_distribution_levels(
                    rules["blocked_distribution_levels"], report
                )

                # TODO: MISP does not support sharing group UUIDs for event reports
                # self.check_blocked_event_report_sharing_groups_uuids(
                #     rules["blocked_sharing_groups_uuids"], report
                # )

    def check_blocked_attribute_tags(
        self, taxonomies_rules: dict, attribute: dict
    ) -> None:
        if taxonomies_rules["blocked_tags"] and "Tag" in attribute:
            for tag in attribute["Tag"]:
                if tag["name"].lower() in [
                    blocked_tag.lower()
                    for blocked_tag in taxonomies_rules["blocked_tags"]
                ]:
                    raise ForbiddenException(
                        "attribute with a blocked tag: %s" % tag["name"]
                    )

    def check_blocked_attribute_distribution_levels(
        self, blocked_distribution_levels: list, attribute: dict
    ) -> None:
        if (
            "distribution" in attribute
            and str(attribute["distribution"]) in blocked_distribution_levels
        ):
            raise ForbiddenException(
                "attribute with a blocked distribution level: %s"
                % attribute["distribution"]
            )

    def check_blocked_attribute_sharing_groups_uuids(
        self, blocked_sharing_groups_uuids: list, attribute: dict
    ) -> None:
        if "SharingGroup" in attribute:
            if attribute["SharingGroup"]["uuid"].lower() in [
                blocked_sharing_groups_uuid.lower()
                for blocked_sharing_groups_uuid in blocked_sharing_groups_uuids
            ]:
                raise ForbiddenException(
                    "attribute with a blocked sharing group uuid: %s"
                    % attribute["SharingGroup"]["uuid"]
                )

    def check_blocked_attribute_types(
        self, blocked_attribute_types: list, attribute: dict
    ) -> None:
        if attribute["type"].lower() in [
            blocked_attribute_type.lower()
            for blocked_attribute_type in blocked_attribute_types
        ]:
            raise ForbiddenException(
                "attribute with a blocked type: %s" % attribute["type"]
            )

    def check_blocked_attribute_categories(
        self, blocked_attribute_categories: list, attribute: dict
    ) -> None:
        if attribute["category"].lower() in [
            blocked_attribute_category.lower()
            for blocked_attribute_category in blocked_attribute_categories
        ]:
            raise ForbiddenException(
                "attribute with a blocked category: %s" % attribute["category"]
            )

    def check_blocked_object_distribution_levels(
        self, blocked_distribution_levels: list, object: dict
    ) -> None:
        if (
            "distribution" in object
            and str(object["distribution"]) in blocked_distribution_levels
        ):
            raise ForbiddenException(
                "object with a blocked distribution level: %s" % object["distribution"]
            )

    def check_blocked_object_sharing_groups_uuids(
        self, blocked_sharing_groups_uuids: list, object: dict
    ) -> None:
        if "SharingGroup" in object:
            if object["SharingGroup"]["uuid"].lower() in [
                blocked_sharing_groups_uuid.lower()
                for blocked_sharing_groups_uuid in blocked_sharing_groups_uuids
            ]:
                raise ForbiddenException(
                    "object with a blocked sharing group uuid: %s"
                    % object["SharingGroup"]["uuid"]
                )

    def check_sharing_group_user_org_uuid(self, user_org_uuid: str, elem: dict) -> None:
        for sharing_group_org in elem["SharingGroup"]["SharingGroupOrg"]:
            if sharing_group_org["Organisation"]["uuid"] == user_org_uuid:
                return None

        for sharing_group_server in elem["SharingGroup"]["SharingGroupServer"]:
            if sharing_group_server["all_orgs"]:
                logger.warning(
                    "sharing group server with `all_orgs` flag found, skip X-UserOrgUUID check"
                )
                return None

        raise ForbiddenException(
            "user with organisation uuid: %s (X-UserOrgUUID) not in sharing group"
            % user_org_uuid
        )

    def check_event_sharing_groups_rules(self, rules: dict, event: dict) -> None:
        self.check_blocked_event_sharing_groups_uuids(
            rules["blocked_sharing_groups_uuids"], event
        )
        if "X-UserOrgUUID" in rules and "SharingGroup" in event["Event"]:
            self.check_sharing_group_user_org_uuid(
                rules["X-UserOrgUUID"], event["Event"]
            )

    def check_object_sharing_groups_rules(self, rules: dict, object: dict) -> None:
        self.check_blocked_object_sharing_groups_uuids(
            rules["blocked_sharing_groups_uuids"], object
        )
        if "X-UserOrgUUID" in rules and "SharingGroup" in object:
            self.check_sharing_group_user_org_uuid(rules["X-UserOrgUUID"], object)

    def check_attribute_sharing_groups_rules(
        self, rules: dict, attribute: dict
    ) -> None:
        self.check_blocked_attribute_sharing_groups_uuids(
            rules["blocked_sharing_groups_uuids"], attribute
        )
        if "X-UserOrgUUID" in rules and "SharingGroup" in attribute:
            self.check_sharing_group_user_org_uuid(rules["X-UserOrgUUID"], attribute)

    def check_blocked_object_types(
        self, blocked_object_types: list, object: dict
    ) -> None:
        if object["name"].lower() in [
            blocked_object_type.lower() for blocked_object_type in blocked_object_types
        ]:
            raise ForbiddenException("object with a blocked type: %s" % object["name"])

    def check_blocked_galaxy_distribution_levels(
        self, blocked_distribution_levels: list, galaxy_cluster: dict
    ) -> None:
        if (
            str(galaxy_cluster["GalaxyCluster"]["distribution"])
            in blocked_distribution_levels
        ):
            raise ForbiddenException(
                "galaxy cluster has blocked distribution level: %s"
                % galaxy_cluster["GalaxyCluster"]["distribution"]
            )

    def check_blocked_analyst_data_distribution_levels(
        self, blocked_distribution_levels: list, analyst_data: dict
    ) -> None:
        if (
            "distribution" in analyst_data
            and str(analyst_data["distribution"]) in blocked_distribution_levels
        ):
            raise ForbiddenException(
                "analyst data has blocked distribution level: %s"
                % analyst_data["distribution"]
            )

    def forbidden(
        self, flow: MISPHTTPFlow, message: str = "endpoint not allowed"
    ) -> None:
        logger.error(
            "request blocked: [%s]%s - %s - source: %s"
            % (flow.request.method, flow.request.path, message, self.get_source(flow))
        )
        flow.metadata["mispguard_blocked"] = True
        flow.response = http.Response.make(
            403, b"Forbidden", {"Content-Type": "text/plain"}
        )

    def allowed(self, flow: MISPHTTPFlow, stage: str) -> None:
        """
        Logs the flow that passed every check of the `request` or `response`
        stage, so allowed and blocked flows are both recorded.
        """
        if flow.metadata.get("mispguard_blocked"):
            return None

        logger.info(
            "%s allowed: [%s]%s - source: %s"
            % (stage, flow.request.method, flow.request.path, self.get_source(flow))
        )

    def get_source(self, flow: http.HTTPFlow) -> str:
        src_ip = flow.client_conn.peername[0]
        src_instance_id = getattr(flow, "src_instance_id", None)
        if src_instance_id is None:
            # flows not enriched, e.g. allowlisted or rejected before the
            # classification, are recorded with the declared source instance
            src_instance_id = (
                (self.config or {}).get("instances_host_mapping", {}).get(src_ip)
            )
        if src_instance_id is not None:
            return "%s (%s)" % (src_ip, src_instance_id)

        return src_ip

    def get_src_instance_id(self, flow: http.HTTPFlow) -> str:
        if flow.client_conn.peername[0] not in self.config["instances_host_mapping"]:
            raise ForbiddenException(
                "source host %s does not exist in instances hosts mapping"
                % flow.client_conn.peername[0]
            )

        return self.config["instances_host_mapping"][flow.client_conn.peername[0]]

    def src_instance_is_allowed(self, flow: http.HTTPFlow) -> bool:
        if flow.client_conn.peername[0] not in self.config["instances_host_mapping"]:
            raise ForbiddenException(
                "source host %s does not exist in instances hosts mapping"
                % flow.client_conn.peername[0]
            )

        return True

    def get_dst_instance_id(self, flow: http.HTTPFlow) -> str:
        if flow.request.host not in self.config["instances_host_mapping"]:
            raise ForbiddenException(
                "destination host %s does not exist in instances hosts mapping"
                % flow.request.host
            )

        return self.config["instances_host_mapping"][flow.request.host]

    # the flow based checks are not cached, a cache keyed by the flow would
    # keep the processed flows (and their message bodies) referenced in memory
    def can_reach_dst_host_port(self, flow: MISPHTTPFlow) -> bool:
        logger.debug(
            "host reach check - src: %s, dst: %s:%d"
            % (flow.src_instance_id, flow.dst_instance_id, flow.request.port)
        )

        if flow.request.port == self.config["instances"][flow.dst_instance_id]["port"]:
            return True

        raise ForbiddenException("destination port is not allowed")

    def can_reach_compartment(self, flow: MISPHTTPFlow) -> bool:
        logger.debug(
            "compartment reach check - src: %s, dst: %s"
            % (flow.src_compartment_id, flow.dst_compartment_id)
        )

        if (
            flow.dst_compartment_id
            in self.config["compartments_rules"]["can_reach"][flow.src_compartment_id]
        ):
            return True

        raise ForbiddenException("cannot reach compartment")

    @lru_cache
    def is_allowed_endpoint(self, method: str, path: str) -> bool:
        for endpoint in self.allowed_endpoints:
            if re.match(endpoint["regex"], path) and method in endpoint["methods"]:
                return True

        return False

    def is_allowed_conditional_endpoint(self, flow: MISPHTTPFlow) -> bool:
        """
        Checks the endpoints that are only allowed if the related setting is
        enabled in the destination instance configuration.
        """
        for endpoint in self.conditional_endpoints:
            if (
                re.match(endpoint["regex"], flow.request.path)
                and flow.request.method in endpoint["methods"]
            ):
                if self.config["instances"][flow.dst_instance_id].get(
                    endpoint["setting"], False
                ):
                    return True

                logger.error(
                    "endpoint %s is not enabled for instance %s, set `%s: true` to allow it"
                    % (flow.request.path, flow.dst_instance_id, endpoint["setting"])
                )
                return False

        return False

    def get_event_from_message(self, message: http.Message) -> dict:
        if message.content is None:
            raise Exception("empty message body")
        try:
            event = message.json()
            if "Event" not in event:
                raise Exception("no `Event` property in request body")
            return event
        except json.decoder.JSONDecodeError:
            raise Exception("invalid JSON body")

    def get_feed_manifest_from_message(self, message: http.Message) -> dict:
        if message.content is None:
            raise Exception("empty message body")
        try:
            manifest = message.json()
            if not isinstance(manifest, dict):
                raise Exception("invalid feed manifest body")
            return manifest
        except json.decoder.JSONDecodeError:
            raise Exception("invalid JSON body")

    def get_shadow_attributes_from_message(self, message: http.Message) -> dict:
        if message.content is None:
            raise Exception("empty message body")
        try:
            return message.json()
        except json.decoder.JSONDecodeError:
            raise Exception("invalid JSON body")

    def get_galaxy_cluster_from_message(self, message: http.Message) -> dict:
        if message.content is None:
            raise Exception("empty message body")
        try:
            return message.json()
        except json.decoder.JSONDecodeError:
            raise Exception("invalid JSON body")


addons = [MispGuard()]
