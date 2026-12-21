"""
Motor de mitigación DDoS (defensivo).

Gestiona el ciclo de vida de los ataques detectados y un conjunto de reglas
de mitigación: bloqueo de IP/CIDR, rate-limit, desafío (challenge) y bloqueo
geográfico. En modo "iptables" aplica los bloqueos reales en el firewall del
host (requiere root); en modo "sim" (defecto) las reglas solo actúan sobre
la simulación, sin tocar el sistema.
"""

import ipaddress
import itertools
import time
import uuid

RULE_LABELS = {
    "block_ip": "Bloqueo de IP",
    "block_cidr": "Bloqueo de rango (CIDR)",
    "rate_limit": "Límite de tasa",
    "challenge": "Desafío (JS/CAPTCHA)",
    "geo_block": "Bloqueo geográfico",
}


class MitigationEngine:
    def __init__(self, mode: str = "sim"):
        self.mode = mode
        self._ids = itertools.count(1)
        self.attacks = {}
        self.finished = []
        self.rules = {}
        self.mitigated_today = 0
        self._apply_iptables = (mode == "iptables")

    # ------------------------------------------------------------ ataques

    def spawn_attack(self, kind, layer, target, source, gbps, mpps, intensity=1.0):
        aid = uuid.uuid4().hex[:10]
        attack = {
            "id": aid,
            "kind": kind,
            "layer": layer,
            "target": target,
            "source": source,
            "gbps": gbps,
            "mpps": mpps,
            "intensity": intensity,
            "started": time.time(),
            "status": "mitigando",
            "mitigation": "Análisis de tráfico en curso",
        }
        self.attacks[aid] = attack
        return attack

    def current_attack(self):
        return next(iter(self.attacks.values()), None)

    def active_attacks(self):
        return sorted(self.attacks.values(), key=lambda a: a["started"], reverse=True)

    def history(self):
        return sorted(self.finished, key=lambda a: a["ended"], reverse=True)[:15]

    def mitigate(self, attack_id: str) -> bool:
        attack = self.attacks.get(attack_id)
        if not attack:
            return False
        attack["status"] = "mitigando"
        attack["mitigation"] = "Mitigación manual solicitada desde el panel"
        self._auto_rule(attack)
        return True

    def _auto_rule(self, attack):
        """Regla automática ante un ataque en curso (rate-limit + challenge)."""
        key = f"auto-{attack['id']}"
        if key not in self.rules:
            self.rules[key] = {
                "id": key,
                "type": "rate_limit",
                "target": attack["target"],
                "reason": f"Respuesta automática a {attack['kind']}",
                "rate": 2000,
                "active": True,
                "auto": True,
                "created": time.time(),
            }

    def effectiveness(self, attack) -> float:
        """0.0 = sin mitigar, 1.0 = tráfico de ataque eliminado por completo."""
        eff = 0.0
        for r in self.rules.values():
            if not r["active"]:
                continue
            tgt = r["target"]
            hits = (
                tgt == attack["target"]
                or tgt == attack["source"]
                or (r["type"] == "block_cidr" and self._ip_in(tgt, attack["source"]))
                or r["type"] in ("geo_block", "challenge")
            )
            if hits:
                eff += {"block_ip": 0.9, "block_cidr": 0.85, "rate_limit": 0.55,
                        "challenge": 0.6, "geo_block": 0.7}[r["type"]]
        if eff >= 0.95:
            self._finish(attack)
        return min(eff, 1.0)

    @staticmethod
    def _ip_in(cidr: str, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return False

    def _finish(self, attack):
        if attack["id"] not in self.attacks:
            return
        attack["status"] = "mitigado"
        attack["ended"] = time.time()
        attack["duration_s"] = int(attack["ended"] - attack["started"])
        self.finished.append(attack)
        self.attacks.pop(attack["id"], None)
        self.mitigated_today += 1

    # ------------------------------------------------------------ reglas

    def add_rule(self, rtype: str, target: str, reason: str, rate: int | None = None):
        rid = uuid.uuid4().hex[:10]
        rule = {
            "id": rid,
            "type": rtype,
            "target": target,
            "reason": reason,
            "rate": rate,
            "active": True,
            "auto": False,
            "created": time.time(),
        }
        self.rules[rid] = rule
        if self._apply_iptables and rtype in ("block_ip", "block_cidr"):
            self._iptables(rule, add=True)
        return rule

    def remove_rule(self, rid: str) -> bool:
        rule = self.rules.get(rid)
        if not rule:
            return False
        if self._apply_iptables and rule["type"] in ("block_ip", "block_cidr"):
            self._iptables(rule, add=False)
        self.rules.pop(rid, None)
        return True

    def list_rules(self):
        rules = sorted(self.rules.values(), key=lambda r: r["created"], reverse=True)
        for r in rules:
            r["label"] = RULE_LABELS.get(r["type"], r["type"])
        return rules

    def blocked_ip_count(self) -> int:
        return len([r for r in self.rules.values()
                    if r["active"] and r["type"] in ("block_ip", "block_cidr")])

    # ------------------------------------------------------------ iptables

    def _iptables(self, rule, add: bool):
        import subprocess
        flag = "-A" if add else "-D"
        target = rule["target"]
        if rule["type"] == "block_cidr":
            args = ["iptables", flag, "INPUT", "-s", target, "-j", "DROP"]
        else:
            args = ["iptables", flag, "INPUT", "-s", target, "-j", "DROP"]
        try:
            subprocess.run(args, check=False, capture_output=True, timeout=5)
        except Exception:
            pass  # nunca romper el panel por un fallo de firewall
