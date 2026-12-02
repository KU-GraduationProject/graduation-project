"""Source-bound scenario-v2 signal rules; no evaluation labels or service IO."""
from __future__ import annotations

import ipaddress
import json
import re

import yaml

FIELDS = ("site", "source", "service", "runtime", "target")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
DEFAULTS = {"external_connections": 3, "internal_endpoints": 6,
            "login_failures": 6, "dependency_errors": 5, "db_rows_per_second": 10000}
DEPENDENCY_PATTERN = r"(?i)(MinioException|io\.minio\.|S3Exception|Unable to execute HTTP request|Connection refused.*(?:minio|9000)|(?:minio|9000).*Connection refused)"


def selector(labels):
    return "{" + ", ".join(k + "=" + json.dumps(v) for k, v in sorted(labels.items())) + "}"


def validate(config, release, allowlist):
    if not isinstance(config, dict) or set(config) != {"version", "thresholds", "network", "postgres_exporter"}:
        raise ValueError("scenario profile requires version/thresholds/network/postgres_exporter")
    if type(config["version"]) is not int or config["version"] != 1:
        raise ValueError("scenario profile version must be 1")
    if not isinstance(config["thresholds"], dict) or set(config["thresholds"]) != set(DEFAULTS):
        raise ValueError("explicit signal thresholds required")
    if any(type(v) is not int or not 1 <= v <= 10**9 for v in config["thresholds"].values()):
        raise ValueError("thresholds must be positive bounded integers")
    net = config["network"]
    if net is not None:
        if (not isinstance(net, dict) or set(net) != {"observer", "observer_instance", "mapping_verified"}
                or net["mapping_verified"] is not True
                or any(not isinstance(net[k], str) or not NAME.fullmatch(net[k]) or "REPLACE" in net[k].upper()
                       for k in ("observer", "observer_instance"))
                or "backend" not in release["gc"]["targets"]):
            raise ValueError("verified backend-to-observer mapping required")
        if (not isinstance(allowlist, dict) or allowlist.get("version") != 1
                or "backend" not in allowlist.get("sources", []) or not isinstance(allowlist.get("allow"), list)):
            raise ValueError("backend allowlist policy required")
        thresholds = allowlist.get("thresholds", {})
        if (type(thresholds.get("min_transfer_bytes")) is not int or thresholds["min_transfer_bytes"] < 1
                or not re.fullmatch(r"[1-9][0-9]*(?:s|m|h)", str(thresholds.get("window", "")))):
            raise ValueError("bounded allowlist transfer threshold/window required")
        for entry in allowlist["allow"]:
            if entry.get("match") == "endpoint":
                ipaddress.ip_address(entry["ip"])
                if type(entry["port"]) is not int or not 1 <= entry["port"] <= 65535:
                    raise ValueError("invalid allowlist endpoint")
            elif entry.get("match") == "service":
                if not NAME.fullmatch(str(entry.get("service", ""))):
                    raise ValueError("invalid allowlist service")
            else:
                raise ValueError("unsupported allowlist match")
    pg = config["postgres_exporter"]
    if pg is not None:
        if (not release["host_postgres"] or not isinstance(pg, dict)
                or set(pg) != {"job", "instance", "database", "metrics_verified"}
                or pg["metrics_verified"] is not True):
            raise ValueError("verified host PostgreSQL exporter required")
        for key in ("job", "database"):
            if not NAME.fullmatch(str(pg[key])) or "REPLACE" in pg[key].upper():
                raise ValueError("invalid PostgreSQL exporter label")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+:[0-9]{1,5}", str(pg["instance"])) or "REPLACE" in pg["instance"].upper():
            raise ValueError("exporter instance must be a verified host:port")
        if not 1 <= int(pg["instance"].rsplit(":", 1)[1]) <= 65535:
            raise ValueError("invalid exporter port")
        if pg["job"] == release["telemetry"]["job"]:
            raise ValueError("PostgreSQL exporter job must be separate from collector")


def rule(name, expr, ident, description, category="security", hold="0m"):
    return {"alert": name, "expr": expr, "for": hold,
            "labels": {**ident, "severity": "warning", "category": category, "rulepack": "scenario-v2"},
            "annotations": {"container": ident["target"], "summary": name, "description": description}}


def json_fields(stream, strings, numbers=()):
    # Validate the entire JSON object and original field types before extracting.
    # Aliases keep attacker-controlled body keys from shadowing trusted labels.
    checks = [f'(eq (printf "%T" (index $o "{k}")) "string")' for k in strings]
    checks += [f'(eq (printf "%T" (index $o "{k}")) "float64")' for k in numbers]
    valid = (' | label_format v2_valid=`{{ $o := fromJson (__line__) }}'
             '{{ if eq (printf "%T" $o) "map[string]interface {}" }}{{ if and '
             + ' '.join(checks) + ' }}true{{end}}{{end}}` | v2_valid="true"')
    extraction = ", ".join(f'v2_{k}="{k}"' for k in (*strings, *numbers))
    return stream + valid + " | json " + extraction + ' | __error__=""'


def network_pipeline(release, config, event_type="connection"):
    name = release["gc"]["targets"]["backend"]["name"]
    p = json_fields(selector({"log_type": "network", "src_service": "backend", "event_type": event_type}),
                    ("observer", "observer_instance", "src_container", "src_service", "event_type", "dst_service", "dst_ip", "connection_id", "protocol"),
                    ("dst_port",))
    return (p + ' | v2_observer_instance=' + json.dumps(config["network"]["observer_instance"])
            + ' | v2_observer=' + json.dumps(config["network"]["observer"])
            + ' | v2_src_container=' + json.dumps(name)
            + ' | v2_src_service="backend" | v2_event_type=' + json.dumps(event_type)
            + ' | v2_protocol=~"tcp|udp" | v2_connection_id!="" | v2_dst_ip!="" | v2_dst_port >= 1 | v2_dst_port <= 65535 | __error__=""')


def unauthorized(p, policy):
    for entry in policy["allow"]:
        if entry["match"] == "service":
            p += " | v2_dst_service!=" + json.dumps(entry["service"])
        else:
            p += " | (v2_dst_ip!=" + json.dumps(entry["ip"]) + " or v2_dst_port!=" + str(entry["port"]) + ")"
    return p


def build(release, config, allowlist):
    validate(config, release, allowlist)
    gc = release["gc"]
    t = config["thresholds"]
    logs, prom, excluded = [], [], []
    def ident(service):
        return {"site": gc["site"], "source": gc["source"], "service": service,
                "runtime": "container", "target": gc["targets"][service]["name"]}
    if "frontend" in gc["targets"]:
        i = ident("frontend")
        p = json_fields(selector({**i, "log_format": "json"}), ("status",))
        p += ' | v2_status >= 400 | v2_status < 500 | __error__=""'
        logs.append(rule("V2ReconScan", f"sum(count_over_time({p} [1m])) > 50", i,
                         "4xx surge is a scan symptom; compare normal broken links. Notify only."))
    if "backend" in gc["targets"]:
        i = ident("backend")
        stream = selector(i)
        logs.append(rule("V2LoginBruteForce", f'sum(count_over_time({stream} |= "[AUTH] 로그인 실패" [2m])) >= {t["login_failures"]}', i,
                         "Aggregate authentication failures; no account identity or lock permission."))
        logs.append(rule("V2DependencyErrors", f'sum(count_over_time({stream} |~ {json.dumps(DEPENDENCY_PATTERN)} [2m])) >= {t["dependency_errors"]}', i,
                         "Object-store/SDK connection errors; inspect outage versus deployment/configuration failure.", "infra"))
    if config["network"]:
        p = network_pipeline(release, config)
        # A failed probe may have null orig_bytes; scanning still counts it.
        # Only the small-connection rule requires a nonnegative numeric byte count.
        ext = unauthorized(p, allowlist)
        ext += ' | json v2_bytes_sent="bytes_sent" | v2_bytes_sent!="" | v2_bytes_sent >= 0 | v2_bytes_sent <= 4096 | __error__=""'
        # Distinct connection IDs prevent duplicate delivery of one Zeek event
        # from looking like many probes. Counts are evidence, not ground truth.
        conns = f'sum by (v2_dst_ip, v2_dst_port, v2_protocol, v2_connection_id) (count_over_time({ext} [5m]))'
        expr = f'count by (v2_dst_ip, v2_dst_port, v2_protocol) ({conns}) >= {t["external_connections"]}'
        logs.append(rule("V2RepeatedExternalConnections", expr, ident("backend"),
                         "Repeated small connections outside allowlist; periodicity/C2 intent require RCA."))
        window = allowlist["thresholds"]["window"]
        minimum = allowlist["thresholds"]["min_transfer_bytes"]
        transfer = unauthorized(p, allowlist)
        transfer += ' | json v2_bytes_sent="bytes_sent" | v2_bytes_sent!="" | v2_bytes_sent >= 0 | __error__="" | unwrap v2_bytes_sent | __error__=""'
        per_connection = f'max by (v2_dst_ip, v2_dst_port, v2_protocol, v2_connection_id) (max_over_time({transfer} [{window}]))'
        logs.append(rule("V2UnauthorizedDataTransfer", f'sum by (v2_dst_ip, v2_dst_port, v2_protocol) ({per_connection}) > {minimum}', ident("backend"),
                         "Final connection bytes outside shared allowlist; one maximum per connection prevents duplicate delivery inflation."))
        early = unauthorized(network_pipeline(release, config, "connection_threshold"), allowlist)
        early += ' | json v2_threshold="observer_meta.bytes_threshold" | v2_threshold!="" | v2_threshold >= ' + str(minimum) + ' | __error__=""'
        logs.append(rule("V2UnauthorizedTransferEarly", f'count(count_over_time({early} [{window}])) > 0', ident("backend"),
                         "Observer byte-threshold event for unauthorized destination; verify observer threshold matches the shared policy."))
        # RFC1918 IPv4 only. Count endpoint diversity, not ordinary requests to
        # one DB port. Scan monitoring deliberately does NOT exclude allowed peers.
        private = r"^(10\..*|192\.168\..*|172\.(1[6-9]|2[0-9]|3[01])\..*)$"
        scan = p + ' | v2_dst_ip=~' + json.dumps(private)
        endpoints = f'sum by (v2_dst_ip, v2_dst_port, v2_protocol) (count_over_time({scan} [2m]))'
        logs.append(rule("V2InternalPortScan", f'count({endpoints}) >= {t["internal_endpoints"]}', ident("backend"),
                         "Distinct internal IP/port fan-out; verify authorized maintenance before isolation."))
    else:
        excluded.append("Network signals: verified observer mapping missing")
    if config["postgres_exporter"]:
        pg = release["host_postgres"]
        i = {k: pg[k] for k in ("site", "source", "target")}
        i.update(service="db", runtime="host")
        labels = {**i, **{k: config["postgres_exporter"][k] for k in ("job", "instance")},
                  "datname": config["postgres_exporter"]["database"]}
        expr = f'sum(rate(pg_stat_database_tup_returned{selector(labels)}[2m])) > {t["db_rows_per_second"]}'
        prom.append(rule("V2DBReadSurge", expr, i,
                         "Database rows visited per second, not rows exfiltrated. Backup can also match; notify only.", hold="30s"))
    else:
        excluded.append("DB read surge: verified pg_stat_database_tup_returned exporter missing")
    return logs, prom, excluded


# ── All-in-one (one machine runs Leafy + AIOps from docker-compose.yml) ──────
# Identity comes from compose-fixed container names, never from per-machine IDs,
# addresses or container recreation. Loki app streams carry service/container_name/
# runtime (their `source` label is stdout/stderr, not a producer). Zeek events carry
# observer="network-observer" and the observer_instance set in observer.yml, which the
# generator copies into both the rules and the backend network binding.
ALLINONE = {
    "site": "allinone", "source": "allinone-compose",
    "targets": {"frontend": "leafy-frontend", "backend": "leafy-backend", "minio": "leafy-minio", "db": "leafy-db"},
    "network": {"observer": "network-observer"},  # observer_instance comes from observer.yml
    "postgres_exporter": {"job": "postgres-exporter", "instance": "postgres-exporter:9187", "database": "leafy"},
}
# Real traversal only (raw, single or double encoded); known-path probes such as
# /.git/config or /.env are reconnaissance and stay with V2ReconScan.
TRAVERSAL_PATTERN = r"(?is).*(?:(?:\.|%2e|%252e){2}(?:/|\\|%2f|%5c|%252f|%255c)|(?:/|%2f|%252f)etc(?:/|%2f|%252f)(?:passwd|shadow)).*"
DB_SLOTS_PATTERN = r"FATAL: +(?:sorry, too many clients already|remaining connection slots are reserved for)"


def validate_allinone(config):
    if not isinstance(config, dict) or set(config) != {"version", "mode", "thresholds", "targets", "network", "postgres_exporter"}:
        raise ValueError("all-in-one profile requires version/mode/thresholds/targets/network/postgres_exporter")
    if type(config["version"]) is not int or config["version"] != 1 or config["mode"] != "allinone":
        raise ValueError("all-in-one profile version 1 / mode allinone required")
    if config["thresholds"] != DEFAULTS or any(type(v) is not int for v in config["thresholds"].values()):
        raise ValueError("all-in-one keeps the #85 default thresholds")
    targets = config["targets"]
    if (not isinstance(targets, dict) or not targets
            or any(type(n) is not str or ALLINONE["targets"].get(s) != n for s, n in targets.items())):
        raise ValueError("all-in-one targets must be the compose-fixed container names")
    net = config["network"]
    if net is not None and (not isinstance(net, dict) or set(net) != {"observer", "observer_instance"}
                            or net["observer"] != ALLINONE["network"]["observer"]
                            or not isinstance(net["observer_instance"], str) or not net["observer_instance"].strip()
                            or "backend" not in targets):
        raise ValueError("all-in-one network requires the compose zeek observer with a nonempty instance on backend")
    if config["postgres_exporter"] is not None and (config["postgres_exporter"] != ALLINONE["postgres_exporter"] or "db" not in targets):
        raise ValueError("all-in-one DB requires the compose postgres-exporter for leafy-db")


def allinone_network_pipeline(config, event_type="connection"):
    net = config["network"]
    stream = selector({"log_type": "network", "src_service": "backend", "event_type": event_type})
    fields = ("observer", "src_container", "src_service", "event_type", "dst_service", "dst_ip", "connection_id", "protocol")
    # Exact match on the configured instance (all-in-one: observer.yml; split: the measurement
    # PC observer.yml via the bundle), same as the release path. Null instances never count.
    p = (json_fields(stream, (fields[0], "observer_instance", *fields[1:]), ("dst_port",))
         + ' | v2_observer_instance=' + json.dumps(net["observer_instance"]))
    return (p + ' | v2_observer=' + json.dumps(net["observer"])
            + ' | v2_src_container=' + json.dumps(config["targets"]["backend"])
            + ' | v2_src_service="backend" | v2_event_type=' + json.dumps(event_type)
            + ' | v2_protocol=~"tcp|udp" | v2_connection_id!="" | v2_dst_ip!="" | v2_dst_port >= 1 | v2_dst_port <= 65535 | __error__=""')


def build_allinone(config, allowlist):
    """Return (loki_rules, prometheus_rules, excluded) for the default compose stack."""
    validate_allinone(config)
    t, targets = config["thresholds"], config["targets"]
    logs, prom, excluded = [], [], []
    def ident(service):
        return {"site": ALLINONE["site"], "source": ALLINONE["source"], "service": service,
                "runtime": "container", "target": targets[service]}
    def stream(service, **extra):
        return selector({"service": service, "container_name": targets[service], "runtime": "container", **extra})
    if "frontend" in targets:
        i = ident("frontend")
        p = json_fields(stream("frontend", log_format="json"), ("status",))
        p += ' | v2_status >= 400 | v2_status < 500 | __error__=""'
        logs.append(rule("V2ReconScan", f"sum(count_over_time({p} [1m])) > 50", i,
                         "4xx surge is a scan symptom; compare normal broken links. Notify only."))
        p = json_fields(stream("frontend", log_format="json"), ("request_uri",))
        p += " | v2_request_uri=~" + json.dumps(TRAVERSAL_PATTERN)
        r = rule("PathTraversalAttempt", f"sum(count_over_time({p} [2m])) > 0", i,
                 "Request URI contains ../ (raw or encoded) or /etc/passwd. Known-path probes (/.git, /.env) are V2ReconScan.")
        r["labels"]["severity"] = "critical"
        logs.append(r)
    if "backend" in targets:
        i = ident("backend")
        s = stream("backend")
        logs.append(rule("V2LoginBruteForce", f'sum(count_over_time({s} |= "[AUTH] 로그인 실패" [2m])) >= {t["login_failures"]}', i,
                         "Aggregate authentication failures; no account identity or lock permission."))
        logs.append(rule("V2DependencyErrors", f'sum(count_over_time({s} |~ {json.dumps(DEPENDENCY_PATTERN)} [2m])) >= {t["dependency_errors"]}', i,
                         "Object-store/SDK connection errors; inspect outage versus deployment/configuration failure.", "infra"))
    if config["network"]:
        p = allinone_network_pipeline(config)
        ext = unauthorized(p, allowlist)
        ext += ' | json v2_bytes_sent="bytes_sent" | v2_bytes_sent!="" | v2_bytes_sent >= 0 | v2_bytes_sent <= 4096 | __error__=""'
        conns = f'sum by (v2_dst_ip, v2_dst_port, v2_protocol, v2_connection_id) (count_over_time({ext} [5m]))'
        logs.append(rule("V2RepeatedExternalConnections", f'count by (v2_dst_ip, v2_dst_port, v2_protocol) ({conns}) >= {t["external_connections"]}',
                         ident("backend"), "Repeated small connections outside allowlist; periodicity/C2 intent require RCA."))
        private = r"^(10\..*|192\.168\..*|172\.(1[6-9]|2[0-9]|3[01])\..*)$"
        endpoints = f'sum by (v2_dst_ip, v2_dst_port, v2_protocol) (count_over_time({p} | v2_dst_ip=~{json.dumps(private)} [2m]))'
        logs.append(rule("V2InternalPortScan", f'count({endpoints}) >= {t["internal_endpoints"]}', ident("backend"),
                         "Distinct internal IP/port fan-out; verify authorized maintenance before isolation."))
        excluded.append("V2UnauthorizedDataTransfer/V2UnauthorizedTransferEarly: existing UnauthorizedDataTransfer/"
                        "UnauthorizedTransferEarly (Pipeline rulegen, same allowlist) already cover the same all-in-one events")
    else:
        excluded.append("Network signals: compose zeek observer missing")
    if "db" in targets:
        i = ident("db")
        s = stream("db")
        r = rule("UnauthorizedDBAccess", f'sum(count_over_time({s} |= "authentication failed" [2m])) > 3', i,
                 "More than 3 PostgreSQL authentication failures in 2m on leafy-db.")
        r["labels"]["severity"] = "critical"
        logs.append(r)
        r = rule("DBConnectionLimit", f'sum(count_over_time({s} |~ {json.dumps(DB_SLOTS_PATTERN)} [2m])) > 0', i,
                 "leafy-db refused a connection for lack of server slots (FATAL too many clients / reserved slots).", "infra")
        r["labels"]["severity"] = "critical"
        logs.append(r)
    if config["postgres_exporter"]:
        e = config["postgres_exporter"]
        labels = {"job": e["job"], "instance": e["instance"], "datname": e["database"]}
        prom.append(rule("V2DBReadSurge", f'sum(rate(pg_stat_database_tup_returned{selector(labels)}[2m])) > {t["db_rows_per_second"]}',
                         ident("db"), "Database rows visited per second, not rows exfiltrated. Backup can also match.", hold="30s"))
    else:
        excluded.append("DB read surge: compose postgres-exporter missing")
    # Attack-shaped CPU: sustained container CPU while nginx request rate did not rise.
    # HighCpuUsage (alert.rules.yml) stays as is. Same 0.5 core level; 2m hold exceeds the
    # C-b short spike (<=60s) and its request increase also excludes it. Missing nginx
    # data never fires (no claim that traffic stayed flat without seeing it).
    traffic_flat = ("sum(rate(nginx_http_requests_total[1m])) <= 1.5 * sum(rate(nginx_http_requests_total[30m] offset 2m)) + 1")
    for service, name in targets.items():
        cpu = (f'sum(irate(container_cpu_usage_seconds_total{{id=~"/docker/.+",cpu="total"}}[30s])'
               f' * on(id) group_left(name) container_name_info{{name={json.dumps(name)}}}) > 0.5')
        prom.append(rule("CpuSaturationWithoutTraffic", f"({cpu}) and on() ({traffic_flat})", ident(service),
                         "Container CPU >0.5 core for 2m while nginx request rate did not increase (process-driven load suspect).",
                         hold="2m"))
    return logs, prom, excluded


# ── Split (측정 PC "site" runs Leafy; AIOps PC runs Loki/Prometheus) ───────────
# Identity comes from the Leafy-PC bundle (site/source/container names). Loki app
# streams carry site/service/container_name/runtime (their `source` label is
# stdout/stderr). Host PostgreSQL logs and exporters carry the host identity.
SPLIT_SERVICES = ("frontend", "backend", "minio")
# observer_instance comes from the measurement PC observer.yml, carried in aiops-bundle.json (#128).
SPLIT_NETWORK = {"observer": "network-observer"}
SPLIT_EXPORTERS = {"nginx": {"job": "nginx-exporter"},
                   "postgres": {"job": "postgres-exporter", "database": "leafy"}}
# security-rules.yml SQLInjectionAttempt pattern; the split variant also accepts the
# URL-encoded forms of `=`, `'` and `(` that nginx logs verbatim in request_uri.
SQLI_ORIGINAL = r"(?i)(union.{0,3}select|or.{0,3}1=1|drop.{0,3}table|sleep\(|extractvalue|information_schema|admin'--|and.{0,3}1=1)"
SQLI_SPLIT = (SQLI_ORIGINAL.replace("=", "(?:=|%3d)").replace("'", "(?:'|%27)")
              .replace(r"sleep\(", r"sleep(?:\(|%28)"))


def _split_name(value, what):
    if type(value) is not str or not NAME.fullmatch(value) or "REPLACE" in value.upper():
        raise ValueError(f"split {what} must be a real name, not a placeholder")
    return value


def validate_split(config):
    keys = {"version", "mode", "site", "source", "thresholds", "targets", "network", "host_postgres", "exporters"}
    if not isinstance(config, dict) or set(config) != keys:
        raise ValueError("split profile requires " + "/".join(sorted(keys)))
    if type(config["version"]) is not int or config["version"] != 1 or config["mode"] != "split":
        raise ValueError("split profile version 1 / mode split required")
    site, source = _split_name(config["site"], "site"), _split_name(config["source"], "source")
    if source.lower() in ("stdout", "stderr"):
        raise ValueError("split source must be a producer, not stdout/stderr")
    if config["thresholds"] != DEFAULTS or any(type(v) is not int for v in config["thresholds"].values()):
        raise ValueError("split keeps the #85 default thresholds")
    targets = config["targets"]
    if not isinstance(targets, dict) or not targets or not set(targets) <= set(SPLIT_SERVICES):
        raise ValueError("split targets must be a nonempty subset of " + "/".join(SPLIT_SERVICES))
    names = [_split_name(n, "target") for n in targets.values()]
    if len(set(names)) != len(names):
        raise ValueError("split target names must be unique")
    net = config["network"]
    if net is not None:
        if (not isinstance(net, dict) or set(net) != {"observer", "observer_instance"}
                or net["observer"] != SPLIT_NETWORK["observer"] or "backend" not in targets):
            raise ValueError("split network requires the zeek observer with an instance on backend")
        _split_name(net["observer_instance"], "observer_instance")
    pg = config["host_postgres"]
    if pg is not None:
        if not isinstance(pg, dict) or set(pg) != {"site", "source", "target"}:
            raise ValueError("host_postgres requires site/source/target")
        for k in pg:
            _split_name(pg[k], "host_postgres " + k)
        if pg["site"] != site or pg["source"] == source or pg["source"].lower() in ("stdout", "stderr") or pg["target"] in names:
            raise ValueError("host_postgres needs the profile site, its own source and a non-container target")
    ex = config["exporters"]
    if (not isinstance(ex, dict) or not set(ex) <= set(SPLIT_EXPORTERS)
            or any(ex[k] != SPLIT_EXPORTERS[k] for k in ex)):
        raise ValueError("split exporters must be the standard nginx-exporter/postgres-exporter jobs")
    if "nginx" in ex and "frontend" not in targets:
        raise ValueError("nginx exporter requires the frontend target")


def build_split(config, allowlist):
    """Return (loki_rules, prometheus_rules, excluded) for the split deployment."""
    validate_split(config)
    site, source, t, targets = config["site"], config["source"], config["thresholds"], config["targets"]
    pg, exporters = config["host_postgres"], config["exporters"]
    logs, prom, excluded = [], [], []
    def ident(service):
        return {"site": site, "source": source, "service": service, "runtime": "container", "target": targets[service]}
    def stream(service, **extra):
        return selector({"site": site, "service": service, "container_name": targets[service],
                         "runtime": "container", **extra})
    def pg_ident():
        return {"site": pg["site"], "source": pg["source"], "service": "db", "runtime": "host", "target": pg["target"]}
    if "frontend" in targets:
        i = ident("frontend")
        p = json_fields(stream("frontend", log_format="json"), ("status",))
        p += ' | v2_status >= 400 | v2_status < 500 | v2_status != 401 | __error__=""'
        logs.append(rule("V2ReconScan", f"sum(count_over_time({p} [1m])) > 50", i,
                         "4xx (not 401) surge is a scan symptom; compare normal broken links. Notify only."))
        p = json_fields(stream("frontend", log_format="json"), ("request_uri",))
        p += " | v2_request_uri=~" + json.dumps(TRAVERSAL_PATTERN)
        r = rule("PathTraversalAttempt", f"sum(count_over_time({p} [2m])) > 0", i,
                 "Request URI contains ../ (raw or encoded) or /etc/passwd. Known-path probes (/.git, /.env) are V2ReconScan.")
        r["labels"]["severity"] = "critical"
        logs.append(r)
        logs.append(rule("SQLInjectionAttempt", f'sum(count_over_time({stream("frontend")} |~ {json.dumps(SQLI_SPLIT)} [2m])) > 5', i,
                         "SQL injection pattern (raw or URL-encoded) in frontend access log; 2nd-stage signal after HighNginxRequestRate."))
    if "backend" in targets:
        i = ident("backend")
        s = stream("backend")
        logs.append(rule("V2LoginBruteForce", f'sum(count_over_time({s} |= "[AUTH] 로그인 실패" [2m])) >= {t["login_failures"]}', i,
                         "Aggregate authentication failures; no account identity or lock permission."))
        logs.append(rule("V2DependencyErrors", f'sum(count_over_time({s} |~ {json.dumps(DEPENDENCY_PATTERN)} [2m])) >= {t["dependency_errors"]}', i,
                         "Object-store/SDK connection errors; inspect outage versus deployment/configuration failure.", "infra"))
    if config["network"]:
        p = allinone_network_pipeline(config)
        ext = unauthorized(p, allowlist)
        ext += ' | json v2_bytes_sent="bytes_sent" | v2_bytes_sent!="" | v2_bytes_sent >= 0 | v2_bytes_sent <= 4096 | __error__=""'
        conns = f'sum by (v2_dst_ip, v2_dst_port, v2_protocol, v2_connection_id) (count_over_time({ext} [5m]))'
        logs.append(rule("V2RepeatedExternalConnections", f'count by (v2_dst_ip, v2_dst_port, v2_protocol) ({conns}) >= {t["external_connections"]}',
                         ident("backend"), "Repeated small connections outside allowlist; periodicity/C2 intent require RCA."))
        private = r"^(10\..*|192\.168\..*|172\.(1[6-9]|2[0-9]|3[01])\..*)$"
        endpoints = f'sum by (v2_dst_ip, v2_dst_port, v2_protocol) (count_over_time({p} | v2_dst_ip=~{json.dumps(private)} [2m]))'
        logs.append(rule("V2InternalPortScan", f'count({endpoints}) >= {t["internal_endpoints"]}', ident("backend"),
                         "Distinct internal IP/port fan-out; verify authorized maintenance before isolation."))
        excluded.append("V2UnauthorizedDataTransfer/V2UnauthorizedTransferEarly: existing UnauthorizedDataTransfer/"
                        "UnauthorizedTransferEarly (Pipeline rulegen, same allowlist) already cover the same split events")
    else:
        excluded.append("Network signals: zeek observer or backend target missing")
    if pg:
        s = selector({"site": pg["site"], "service": "db", "runtime": "host", "target": pg["target"]})
        r = rule("UnauthorizedDBAccess", f'sum(count_over_time({s} |= "authentication failed" [2m])) > 3', pg_ident(),
                 "More than 3 PostgreSQL authentication failures in 2m on the host PostgreSQL.")
        r["labels"]["severity"] = "critical"
        logs.append(r)
        excluded.append("DBConnectionLimit: host jsonlog has no \"FATAL:\" text prefix, and F2-c is BLOCKED on the Windows host PostgreSQL 17")
    else:
        excluded.append("UnauthorizedDBAccess/DBConnectionLimit: host PostgreSQL identity missing")
    if pg and "postgres" in exporters:
        e = exporters["postgres"]
        labels = {"job": e["job"], "site": site, "datname": e["database"]}
        prom.append(rule("V2DBReadSurge", f'sum(rate(pg_stat_database_tup_returned{selector(labels)}[2m])) > {t["db_rows_per_second"]}',
                         pg_ident(), "Database rows visited per second, not rows exfiltrated. Backup can also match.", hold="30s"))
    else:
        excluded.append("DB read surge: host PostgreSQL identity or postgres-exporter missing")
    if "nginx" in exporters:
        nginx = selector({"job": exporters["nginx"]["job"], "site": site})
        flat = (f"sum(rate(nginx_http_requests_total{nginx}[1m])) <= 1.5 * "
                f"sum(rate(nginx_http_requests_total{nginx}[30m] offset 2m)) + 1")
        for service, name in targets.items():
            cpu = (f'sum(irate(container_cpu_usage_seconds_total{{id=~"/docker/.+",cpu="total",site={json.dumps(site)}}}[30s])'
                   f' * on(id) group_left(name) container_name_info{{name={json.dumps(name)},site={json.dumps(site)}}}) > 0.5')
            prom.append(rule("CpuSaturationWithoutTraffic", f"({cpu}) and on() ({flat})", ident(service),
                             "Container CPU >0.5 core for 2m while nginx request rate did not increase (process-driven load suspect).",
                             hold="2m"))
    else:
        excluded.append("CpuSaturationWithoutTraffic: nginx-exporter missing")
    return logs, prom, excluded
