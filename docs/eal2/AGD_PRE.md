# MISP Guard - Preparative Procedures (AGD_PRE.1)

| | |
|-|-|
| **Document** | Preparative Procedures (AGD_PRE.1) |
| **Evaluation** | [Common Criteria EAL 2 Evaluation](README.md), document version 1.5 |
| **Target of Evaluation** | MISP Guard v1.5 |
| **Date** | 2026-12-15 |
| **Author** | CIRCL - Computer Incident Response Center Luxembourg (developer of the TOE) |

## 1. Scope

The installation and setup instructions are in the `README.md` file of the repository at the tag `v1.5`. The project wiki is not versioned with the TOE and is not part of the evaluated guidance. The procedures below complement the README and take precedence over it for the evaluated configuration.

## 2. Installation and Preparation Procedure

1. **Verify the delivery** as described in [ALC.md](ALC.md) Section 3.
2. **Install the evaluated configuration**: Python 3.12 and, in a virtual environment, the locked dependencies of [ST.md](ST.md) Section 3.1 (`pip` verifies their hashes and refuses any other version):
   ```
   $ cd misp-guard/src
   $ python3.12 -m venv .venv
   $ . .venv/bin/activate
   $ pip install -r requirements.txt
   ```
3. **Create a dedicated, non privileged user** to run MISP Guard. Only this user can write `src/logs/`. The configuration file, `mispguard.py`, `config.schema.json`, `logging.yaml` and the virtual environment are only writable by the administrators and readable by the MISP Guard user.
4. **Generate the interception certificate and key** (OE.TLS), store them in a file readable only by the MISP Guard user, and configure each MISP instance to trust that certificate for its synchronization only, not in a system wide trust store.
5. **Configure the log retention**: set `handlers.file.backupCount` in `logging.yaml` to at least `1825` (five years with the default daily rotation). Forward the logs to a protected log management system if the local storage cannot guarantee their retention (OE.AUDIT).
6. **Write the configuration** from `config.json.dist`: declare every instance with its `ip`, `host`, `port` and `compartment_id`, the compartments rules, the rule set of each instance and feed, and keep the allowlists empty unless strictly needed. Keep `allow_sightings`, `allow_sync_auth_key_refresh` and `allow_caching` disabled unless the residual risks of [ADV_FSP.md](ADV_FSP.md) Sections 3.2 and 4.5 are accepted.
7. **Start MISP Guard from the `src/` directory**, without `--ssl-insecure` (`-k`) and without `-v`:
   ```
   $ mitmdump -s mispguard.py -p 8888 --certs *=cert.pem --set config=config.json
   ```
   Check that the log contains `MispGuard initialized`.
8. **Configure the MISP instances** to use MISP Guard as proxy (`Proxy.host`, `Proxy.port`), and the network so that they cannot communicate by any other path (OE.NETWORK).
9. The containerized deployment of the `misp-docker` project, whose example uses `--ssl-insecure`, is not the evaluated configuration.
