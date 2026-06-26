"""
Syslog/CEF client — streams audit events to Splunk/QRadar in real-time.
Supports UDP, TCP, and TLS-wrapped TCP via configurable SYSLOG_PROTOCOL.

CEF format: CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extensions
"""
import asyncio
import logging
import ssl
import socket
from datetime import datetime, timezone

from var_core.config import settings

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "RESOLVED": 3,
    "DISCOVERED": 5,
    "AWAITING_SCOPE": 5,
    "AWAITING_PLAN": 5,
    "BLOCKED": 7,
    "STALLED": 8,
    "ABANDONED": 6,
}


class SyslogClient:
    def __init__(self) -> None:
        self._host = settings.syslog_host
        self._port = settings.syslog_port
        self._protocol = settings.syslog_protocol.upper()  # UDP | TCP | TLS
        self._enabled = bool(self._host)
        self._writer: asyncio.StreamWriter | None = None
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        if not self._enabled or self._protocol == "UDP":
            return
        ssl_ctx = None
        if self._protocol == "TLS":
            ssl_ctx = ssl.create_default_context()
        reader, self._writer = await asyncio.open_connection(
            self._host, self._port, ssl=ssl_ctx
        )
        logger.info("Syslog TCP%s connected to %s:%s", "/TLS" if ssl_ctx else "", self._host, self._port)

    async def close(self) -> None:
        if self._writer:
            self._writer.close()
            await self._writer.wait_closed()

    async def emit(
        self,
        *,
        campaign_id: str,
        event: str,
        actor: str,
        cve_id: str = "",
        severity_override: int | None = None,
        extra: dict | None = None,
    ) -> None:
        if not self._enabled:
            return
        severity = severity_override or _SEVERITY_MAP.get(event, 5)
        cef = _build_cef(
            signature_id=event,
            name=f"VAR Campaign {event}",
            severity=severity,
            campaign_id=campaign_id,
            cve_id=cve_id,
            actor=actor,
            extra=extra or {},
        )
        try:
            await self._send(cef)
        except Exception:
            logger.warning("Syslog emit failed — dropping event %s for %s", event, campaign_id)

    async def _send(self, cef_message: str) -> None:
        # RFC 5424 syslog header: <PRI>VERSION TIMESTAMP HOSTNAME APP PROCID MSGID SD MSG
        pri = (1 << 3) | 5   # facility=user, severity=notice
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        frame = f"<{pri}>1 {ts} var-system var-orchestrator - - - {cef_message}\n"
        encoded = frame.encode("utf-8")

        if self._protocol == "UDP":
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.sendto(encoded, (self._host, self._port))
            finally:
                sock.close()
        else:
            async with self._lock:
                if self._writer is None or self._writer.is_closing():
                    await self.connect()
                if self._writer:
                    self._writer.write(encoded)
                    await self._writer.drain()


def _build_cef(
    *,
    signature_id: str,
    name: str,
    severity: int,
    campaign_id: str,
    cve_id: str,
    actor: str,
    extra: dict,
) -> str:
    ext_pairs = [
        f"cs1={campaign_id}",
        f"cs1Label=CampaignID",
        f"cs2={cve_id or 'N/A'}",
        f"cs2Label=CVE_ID",
        f"suser={_cef_escape(actor)}",
        f"rt={int(datetime.utcnow().timestamp() * 1000)}",
    ]
    for k, v in extra.items():
        ext_pairs.append(f"cs3={_cef_escape(str(v))}")
        ext_pairs.append(f"cs3Label={_cef_escape(str(k))}")
        break  # CEF has limited custom string fields; use first extra only

    extensions = " ".join(ext_pairs)
    return (
        f"CEF:0|SuperML|VAR|1.0.0|{signature_id}|{_cef_escape(name)}|{severity}|{extensions}"
    )


def _cef_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", " ")


syslog = SyslogClient()
