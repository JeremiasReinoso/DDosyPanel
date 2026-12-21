"""
Motor de tráfico: genera una serie temporal realista de bps/pps para el
dashboard y propaga eventos de ataque al motor de mitigación.

En modo "sim" (defecto) todo el volumen de ataque se simula de forma
determinista pero con variación aleatoria. Las reglas de mitigación
activas reducen el volumen observado, de modo que el panel refleja
el efecto real de aplicar reglas.
"""

import asyncio
import random
import time
from collections import deque

ATTACK_TYPES = [
    ("SYN Flood", "L3/L4", 0.9),
    ("UDP Flood", "L3/L4", 1.15),
    ("DNS Amplificación", "L3/L4", 1.35),
    ("HTTP Flood", "L7", 0.55),
    ("Slowloris", "L7", 0.28),
    ("ACK Flood", "L3/L4", 0.75),
]

TARGETS = ["203.0.113.10", "203.0.113.24", "198.51.100.7", "api.ejemplo.net", "cdn.ejemplo.net"]
SOURCES = ["185.220.101.4", "45.148.10.88", "91.240.118.172", "103.75.201.33",
           "167.248.133.45", "92.63.197.48", "194.26.29.90", "Tor exit relay",
           "Botnet Mirai (mixta)", "Red residencial comprometida", "VPS cloud abuse"]


class TrafficEngine:
    def __init__(self, maxlen: int = 240):
        self.bps = deque(maxlen=maxlen)
        self.pps = deque(maxlen=maxlen)
        self.legit_bps = deque(maxlen=maxlen)
        self.started = time.time()
        self._attack_boost = 0.0
        self._current_attack = None
        self._seed_baseline()

    def _seed_baseline(self):
        now = time.time()
        for _ in range(120):
            base = random.uniform(0.7, 1.0)
            self.bps.append((now, base))
            self.pps.append((now, base * 130))
            self.legit_bps.append((now, base))

    async def run(self, mitigation, tick: float = 1.0):
        """Bucle de simulación. Se lanza como tarea en el arranque."""
        while True:
            await asyncio.sleep(tick)
            now = time.time()

            # El motor de mitigación decide si hay ataque activo
            attack = mitigation.current_attack()
            if attack and self._current_attack is not attack["id"]:
                self._current_attack = attack["id"]
                self._attack_boost = random.uniform(6, 22)

            if attack:
                decay = mitigation.effectiveness(attack)
                peak = self._attack_boost * attack.get("intensity", 1.0)
                raw = peak * (1.0 - decay) * random.uniform(0.75, 1.25)
                self._attack_boost *= 0.995
            else:
                self._current_attack = None
                self._attack_boost = max(0.0, self._attack_boost - 0.15)
                raw = self._attack_boost * random.uniform(0.6, 1.0)

            legit = random.uniform(0.7, 1.05)
            self.legit_bps.append((now, legit))
            self.bps.append((now, legit + raw))
            self.pps.append((now, (legit + raw) * random.uniform(110, 150)))

            # De vez en cuando el motor de mitigación genera un evento nuevo
            if random.random() < 0.006:
                kind, layer, mult = random.choice(ATTACK_TYPES)
                mitigation.spawn_attack(
                    kind=kind,
                    layer=layer,
                    target=random.choice(TARGETS),
                    source=random.choice(SOURCES),
                    gbps=round(random.uniform(2, 40) * mult, 2),
                    mpps=round(random.uniform(0.4, 8) * mult, 2),
                    intensity=mult,
                )

    def series(self, points: int = 90):
        points = max(10, min(points, self.bps.maxlen))
        return {
            "timestamps": [round(t) for t, _ in list(self.bps)[-points:]],
            "bps": [round(v, 3) for _, v in list(self.bps)[-points:]],
            "pps": [round(v, 1) for _, v in list(self.pps)[-points:]],
            "legit": [round(v, 3) for _, v in list(self.legit_bps)[-points:]],
        }

    def snapshot(self):
        bps = self.bps[-1][1] if self.bps else 0.0
        pps = self.pps[-1][1] if self.pps else 0.0
        return {
            "gbps": round(bps, 2),
            "mpps": round(pps / 1000, 2),
            "attack_gbps": round(max(0.0, bps - self.legit_bps[-1][1]), 2),
            "peak_gbps": round(max(v for _, v in self.bps), 2),
            "uptime_s": int(time.time() - self.started),
        }
