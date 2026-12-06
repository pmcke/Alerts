#!/usr/bin/env python3

import time
import sqlite3
import logging
import configparser
import os
import sys
import hmac
import hashlib
import urllib.parse
import html as htmlmod
from datetime import datetime, timedelta, timezone

import paho.mqtt.client as mqtt
from mailjet_rest import Client

# ----------------------------
# Logging (journald/console)
# ----------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("camera_monitor")

# ----------------------------
# Paths
# ----------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Default DB + config paths (can be overridden in config.ini if you add entries later)
DB_PATH = os.path.join(BASE_DIR, "stations.db")
CONFIG_FILE = os.path.join(BASE_DIR, "config.ini")

# Templates: primary (your working dir) + fallback (system path)
TEMPLATE_DIR_PRIMARY = os.path.join(BASE_DIR, "templates")
TEMPLATE_DIR_FALLBACK = "/etc/camera-monitor/templates"

TEMPLATE_CAMERA_ONLY_DOWN = "camera_only_down.html"
TEMPLATE_FULL_SYSTEM_DOWN = "full_system_down.html"
TEMPLATE_HASNT_REBOOTED = "hasnt_rebooted.html"
TEMPLATE_LUXMETER_DOWN = "luxmeterdown.html"
TEMPLATE_FAULT_CORRECTED = "fault_corrected.html"

# New: report log file (append-only)
REPORT_LOG_PATH = os.path.join(BASE_DIR, "camera_monitor.log")


def _utc_stamp(dt: datetime | None = None) -> str:
    """UTC timestamp for the report log."""
    if dt is None:
        dt = datetime.now(timezone.utc)
    dt = dt.astimezone(timezone.utc).replace(microsecond=0)
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def report_log_line(station: str, state: str, status: str, extra: str = "", when_utc: datetime | None = None):
    """
    Append a single line to camera_monitor.log.
    Format:
      <UTC datetime>,<station>,<state>,<status>[,<extra>]

    Examples:
      2026-02-17 03:21:00 UTC,nz0014,silence_down,OCCURRING
      2026-02-17 04:10:00 UTC,nz0014,silence_down,CORRECTED
      2026-02-17 04:10:05 UTC,nz0014,email,SENT,to=gmn@example.com subject="..."
    """
    try:
        station = (station or "").strip().lower()
        state = (state or "").strip()
        status = (status or "").strip()
        ts = _utc_stamp(when_utc)

        parts = [ts, station, state, status]
        if extra:
            parts.append(extra)

        line = ",".join(parts)

        # Ensure directory exists (should, but be safe)
        os.makedirs(os.path.dirname(REPORT_LOG_PATH), exist_ok=True)

        with open(REPORT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        # Never let reporting break monitoring
        logger.exception("Failed writing to report log")


# ----------------------------
# Load config
# ----------------------------
config = configparser.ConfigParser()
read_ok = config.read(CONFIG_FILE)
if not read_ok:
    logger.error(f"Could not read config file: {CONFIG_FILE}")
    sys.exit(1)

# ----------------------------
# Apply logging level from config.ini (after config is loaded)
# ----------------------------
LOG_LEVEL_STR = config.get("logging", "level", fallback="INFO").upper().strip()
LOG_LEVEL_MAP = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}
LOG_LEVEL = LOG_LEVEL_MAP.get(LOG_LEVEL_STR, logging.INFO)

# Update root logger + any existing handlers (journald)
root_logger = logging.getLogger()
root_logger.setLevel(LOG_LEVEL)
for h in root_logger.handlers:
    try:
        h.setLevel(LOG_LEVEL)
    except Exception:
        pass

logger.setLevel(LOG_LEVEL)
logger.info(f"Logging level set to {LOG_LEVEL_STR}")

# MQTT
MQTT_HOST = config.get("mqtt", "host", fallback="")
MQTT_PORT = config.getint("mqtt", "port", fallback=8883)
MQTT_USER = config.get("mqtt", "username", fallback="")
MQTT_PASS = config.get("mqtt", "password", fallback="")
MQTT_TOPIC = config.get("mqtt", "topic", fallback="meteorcams/#")

MQTT_TLS = config.getboolean("mqtt", "tls", fallback=(MQTT_PORT == 8883))
# Optional: allow insecure TLS (NOT recommended) if you are debugging cert issues
MQTT_TLS_INSECURE = config.getboolean("mqtt", "tls_insecure", fallback=False)

# Monitor
CHECK_INTERVAL = config.getint("monitor", "check_interval_seconds", fallback=60)
TIMEOUT_MINUTES = config.getint("monitor", "timeout_minutes", fallback=15)

# Optional: separate "silence" timeout (no MQTT messages at all)
SILENCE_TIMEOUT_MINUTES = config.getint("monitor", "silence_timeout_minutes", fallback=25)

LUX_TIMEOUT_MINUTES = config.getint("monitor", "lux_timeout_minutes", fallback=25)

# If NOTHING arrives from MQTT at all for this long, treat it as a local/server outage
# and suppress Scenario FullSystemDown emails (prevents “email burst” when MQTT returns).
GLOBAL_OUTAGE_MINUTES = config.getint("monitor", "global_outage_minutes", fallback=10)

# If this percentage of active stations are overdue for silence_down at the same
# time, assume this is probably an MQTT/broker/monitoring path problem rather
# than many real station failures. This suppresses individual FullSystemDown
# emails. Set to 0 to disable percentage-based suppression.
GLOBAL_OUTAGE_STATION_PERCENT = config.getfloat(
    "monitor",
    "global_outage_station_percent",
    fallback=40.0,
)
GLOBAL_OUTAGE_STATION_PERCENT = max(0.0, min(100.0, GLOBAL_OUTAGE_STATION_PERCENT))

# Scenario C: "hasn't rebooted"
REBOOT_THRESHOLD_HOURS = config.getint("monitor", "reboot_threshold_hours", fallback=30)

# Reminder/escalation (repeat alerts, then auto-unsubscribe)
REMINDER_INTERVAL_HOURS = config.getint("monitor", "reminder_interval_hours", fallback=24)
REMINDER_MAX_REPEATS = config.getint("monitor", "reminder_max_repeats", fallback=3)

# Optional: enable/disable each scenario independently
ENABLE_SCENARIO_CAMERA_STATUS = config.getboolean("monitor", "enable_camera_status_scenario", fallback=True)
ENABLE_SCENARIO_SILENCE = config.getboolean("monitor", "enable_silence_scenario", fallback=True)
ENABLE_SCENARIO_REBOOT = config.getboolean("monitor", "enable_reboot_scenario", fallback=True)
ENABLE_SCENARIO_LUX = config.getboolean("monitor", "enable_lux_scenario", fallback=True)
ENABLE_FAULT_CORRECTED_EMAIL = config.getboolean("monitor", "enable_fault_corrected_email", fallback=False)

# Mailjet
MAILJET_API_KEY = config.get("mailjet", "api_key", fallback="")
MAILJET_SECRET = config.get("mailjet", "api_secret", fallback="")
FROM_EMAIL = config.get("mailjet", "from_email", fallback="")
FROM_NAME = config.get("mailjet", "from_name", fallback="Camera Alerts")

# Unsubscribe URL base (points to your unsubscribe web service)
UNSUB_BASE_URL = config.get("mailjet", "unsubscribe_url", fallback="").strip()

# Optional Mailjet BCC list (comma-separated in config.ini)
MAILJET_BCC = [
    e.strip() for e in config.get("mailjet", "bcc_emails", fallback="").split(",") if e.strip()
]

# Support contacts shown inside email templates (comma-separated)
SUPPORT_EMAILS = [
    e.strip()
    for e in config.get("mailjet", "support_emails", fallback="").split(",")
    if e.strip()
]


def build_support_contacts_html(emails):
    """
    Returns HTML like:
      x@y (<a href="mailto:x@y">x@y</a>)<br>...
    Currently shows email only; names can be added later.
    """
    if not emails:
        return ""

    lines = []
    for e in emails:
        esc = htmlmod.escape(e)
        lines.append(f'{esc} (<a href="mailto:{esc}">{esc}</a>)')

    return "<br>".join(lines)


# Secret used to HMAC-sign unsubscribe links (recommended in env var)
UNSUBSCRIBE_SECRET = os.environ.get("UNSUBSCRIBE_SECRET", "")

# Basic config sanity checks (don’t print secrets)
if not MQTT_HOST:
    logger.error("Missing [mqtt] host in config.ini")
    sys.exit(1)
if not MQTT_USER:
    logger.warning("Missing [mqtt] username in config.ini (broker may refuse connection)")
if not MAILJET_API_KEY or not MAILJET_SECRET:
    logger.warning("Missing Mailjet credentials (emails will fail)")
if not FROM_EMAIL:
    logger.warning("Missing Mailjet from_email (emails will fail)")
if not UNSUB_BASE_URL:
    logger.warning("Missing mailjet.unsubscribe_url in config.ini (unsubscribe links will be omitted)")
if not SUPPORT_EMAILS:
    logger.warning("No mailjet.support_emails configured (support_contacts placeholder will be empty)")
if not UNSUBSCRIBE_SECRET:
    logger.warning("UNSUBSCRIBE_SECRET env var not set (signed unsubscribe links will be omitted)")

# ----------------------------
# Mailjet setup
# ----------------------------
mailjet = Client(auth=(MAILJET_API_KEY, MAILJET_SECRET), version="v3.1")

# ----------------------------
# Shared state
# ----------------------------
last_seen = {}        # station -> datetime (UTC), updated on ANY received MQTT message
last_any_mqtt = None  # datetime (UTC) of last MQTT message from ANY station


# ----------------------------
# Database helpers
# ----------------------------
def db_connect():
    return sqlite3.connect(DB_PATH)


def get_recipient(station: str):
    """Return (email, unsubscribed) for station, or None."""
    station = (station or "").strip().lower()
    conn = db_connect()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT email, unsubscribed
        FROM stations
        WHERE LOWER(station) = ?
        LIMIT 1
        """,
        (station,),
    )
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    email = (row[0] or "").strip()
    unsubscribed = int(row[1] or 0)
    return email, unsubscribed


def get_active_stations():
    """
    Return list of stations (lowercase) that should receive alerts:
    - Must exist in DB
    - unsubscribed = 0
    """
    conn = db_connect()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT station
        FROM stations
        WHERE COALESCE(CAST(TRIM(unsubscribed) AS INTEGER), 0) = 0
        """
    )
    rows = cur.fetchall()
    conn.close()
    return [str(r[0]).strip().lower() for r in rows if r and r[0]]


def get_reboot_watch_stations():
    """
    Return list of stations (lowercase) that should be checked for reboot issues:
    - reboot = 1
    - unsubscribed = 0
    """
    conn = db_connect()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT station
        FROM stations
        WHERE COALESCE(CAST(reboot AS INTEGER), 0) = 1
          AND COALESCE(CAST(TRIM(unsubscribed) AS INTEGER), 0) = 0
        """
    )
    rows = cur.fetchall()
    conn.close()
    return [str(r[0]).strip().lower() for r in rows if r and r[0]]


def get_lux_watch_stations():
    """
    Return list of stations (lowercase) that should be checked for luxmeter issues:
    - lux = 1
    - unsubscribed = 0
    """
    conn = db_connect()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT station
        FROM stations
        WHERE COALESCE(CAST(lux AS INTEGER), 0) = 1
          AND COALESCE(CAST(TRIM(unsubscribed) AS INTEGER), 0) = 0
        """
    )
    rows = cur.fetchall()
    conn.close()
    return [str(r[0]).strip().lower() for r in rows if r and r[0]]


# ----------------------------
# Alert reminder state helpers (persisted in SQLite)
# ----------------------------
def ensure_alert_state_table():
    """Create alert_state table if it doesn't exist."""
    conn = db_connect()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alert_state (
          station TEXT NOT NULL,
          scenario TEXT NOT NULL,
          first_sent_utc TEXT NOT NULL,
          last_sent_utc  TEXT NOT NULL,
          send_count INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (station, scenario)
        )
        """
    )
    conn.commit()
    conn.close()


def scenario_display_name(scenario: str) -> str:
    """Human-readable names for scenario IDs used in alert_state/logs."""
    names = {
        "camera_status_down": "Camera offline",
        "silence_down": "Full system offline",
        "hasnt_rebooted": "Reboot failure",
        "luxmeter_down": "Luxmeter offline",
    }
    scenario = (scenario or "").strip()
    return names.get(scenario, scenario.replace("_", " ").strip().title())


def _parse_utc_from_db(value: str, fallback: datetime | None = None) -> datetime:
    """Parse a UTC datetime string from SQLite alert_state fields."""
    if fallback is None:
        fallback = datetime.now(timezone.utc)

    try:
        s = str(value or "").strip().replace("Z", "+00:00")
        if not s:
            return fallback.astimezone(timezone.utc).replace(microsecond=0)

        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)

        return dt.replace(microsecond=0)
    except Exception:
        logger.warning(f"Could not parse alert_state UTC datetime: {value!r}")
        return fallback.astimezone(timezone.utc).replace(microsecond=0)


def send_fault_corrected_email(
    station: str,
    scenario: str,
    first_sent_utc: datetime | None = None,
    corrected_utc: datetime | None = None,
):
    """
    Send a fault-corrected notification, if enabled in config.ini.

    The {time} placeholder is the original alert_state.first_sent_utc value,
    i.e. when the fault was first recorded as occurring/sent.
    """
    if not ENABLE_FAULT_CORRECTED_EMAIL:
        return

    station = (station or "").strip().lower()
    scenario = (scenario or "").strip()
    if not station or not scenario:
        return

    if corrected_utc is None:
        corrected_utc = datetime.now(timezone.utc)
    corrected_utc = corrected_utc.astimezone(timezone.utc).replace(microsecond=0)

    if first_sent_utc is None:
        first_sent_utc = corrected_utc
    first_sent_utc = first_sent_utc.astimezone(timezone.utc).replace(microsecond=0)

    fault_start_time = first_sent_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
    corrected_time = corrected_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
    fault_name = scenario_display_name(scenario)

    send_email(
        station=station,
        subject=f"Fault corrected: {station.upper()} - {fault_name}",
        template_filename=TEMPLATE_FAULT_CORRECTED,
        template_vars={
            "time": fault_start_time,
            "first_sent_utc": fault_start_time,
            "fault_start_time": fault_start_time,
            "corrected_time": corrected_time,
            "scenario": htmlmod.escape(scenario),
            "fault": htmlmod.escape(fault_name),
            "fault_name": htmlmod.escape(fault_name),
        },
    )


def clear_alert_state(station: str, scenario: str, notify_corrected: bool = True):
    """
    Deletes an alert_state record.
    If a record existed and is removed, write a CORRECTED entry to camera_monitor.log.
    If enabled, also send fault_corrected.html through the normal email path.

    The corrected email uses alert_state.first_sent_utc for the template {time}
    value, so read it before deleting the row.
    """
    station = (station or "").strip().lower()
    scenario = (scenario or "").strip()
    if not station or not scenario:
        return

    conn = db_connect()
    cur = conn.cursor()

    # Did a record exist? If so, preserve first_sent_utc before deleting it.
    cur.execute(
        "SELECT first_sent_utc FROM alert_state WHERE station=? AND scenario=? LIMIT 1",
        (station, scenario),
    )
    row = cur.fetchone()
    existed = row is not None
    first_sent_utc = _parse_utc_from_db(row[0]) if existed else None

    cur.execute(
        "DELETE FROM alert_state WHERE station=? AND scenario=?",
        (station, scenario),
    )
    conn.commit()
    conn.close()

    if existed:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        report_log_line(station, scenario, "CORRECTED", when_utc=now)
        if notify_corrected:
            send_fault_corrected_email(
                station,
                scenario,
                first_sent_utc=first_sent_utc,
                corrected_utc=now,
            )


def mark_station_unsubscribed(station: str, reason: str = ""):
    station = (station or "").strip().lower()
    if not station:
        return

    conn = db_connect()
    cur = conn.cursor()

    # Check current status first
    cur.execute(
        "SELECT unsubscribed FROM stations WHERE LOWER(station)=? LIMIT 1",
        (station,),
    )
    row = cur.fetchone()

    if not row:
        conn.close()
        return

    already_unsub = int(row[0] or 0)

    if already_unsub:
        conn.close()
        return  # do nothing if already unsubscribed

    # Perform the update
    cur.execute(
        "UPDATE stations SET unsubscribed=1 WHERE station=?",
        (station,),
    )
    conn.commit()
    conn.close()

    logger.warning(f"{station}: auto-unsubscribed. reason={reason}")

    # ---- NEW: write to camera_monitor.log ----
    report_log_line(
        station,
        "auto_unsubscribe",
        "TRIGGERED",
        extra=f"reason={reason}"
    )


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def should_send_alert_now(station: str, scenario: str, now: datetime) -> str:
    """Return: 'send', 'skip', or 'auto_unsub'.

    Total allowed emails = 1 initial + REMINDER_MAX_REPEATS reminders.
    """
    station = (station or "").strip().lower()
    scenario = (scenario or "").strip()
    if not station or not scenario:
        return "skip"

    interval = timedelta(hours=REMINDER_INTERVAL_HOURS)
    max_total_sends = 1 + max(0, int(REMINDER_MAX_REPEATS))

    conn = db_connect()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT last_sent_utc, send_count
        FROM alert_state
        WHERE station=? AND scenario=?
        """,
        (station, scenario),
    )
    row = cur.fetchone()

    if not row:
        # First send: create state row (send_count will become 1 after record_alert_sent)
        now_iso = _utc_iso(now)
        cur.execute(
            """
            INSERT INTO alert_state (station, scenario, first_sent_utc, last_sent_utc, send_count)
            VALUES (?, ?, ?, ?, 0)
            """,
            (station, scenario, now_iso, now_iso),
        )
        conn.commit()
        conn.close()

        # Report: entering error state (as defined by creation of alert_state record)
        report_log_line(station, scenario, "OCCURRING", when_utc=now)

        return "send"

    last_sent_utc, send_count = row

    if int(send_count) >= max_total_sends:
        conn.close()
        return "auto_unsub"

    # Parse last_sent
    try:
        s = str(last_sent_utc).replace("Z", "+00:00")
        last_sent = datetime.fromisoformat(s)
        if last_sent.tzinfo is None:
            last_sent = last_sent.replace(tzinfo=timezone.utc)
        else:
            last_sent = last_sent.astimezone(timezone.utc)
    except Exception:
        last_sent = now - interval  # fail-safe: allow send

    if (now - last_sent) < interval:
        conn.close()
        return "skip"

    conn.close()
    return "send"


def record_alert_sent(station: str, scenario: str, now: datetime):
    station = (station or "").strip().lower()
    scenario = (scenario or "").strip()
    if not station or not scenario:
        return
    conn = db_connect()
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE alert_state
        SET last_sent_utc=?, send_count=send_count+1
        WHERE station=? AND scenario=?
        """,
        (_utc_iso(now), station, scenario),
    )
    conn.commit()
    conn.close()


def get_alert_send_count(station: str, scenario: str):
    """Return alert_state.send_count for station/scenario, or None if unavailable."""
    station = (station or "").strip().lower()
    scenario = (scenario or "").strip()
    if not station or not scenario:
        return None

    conn = db_connect()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT send_count
        FROM alert_state
        WHERE station=? AND scenario=?
        LIMIT 1
        """,
        (station, scenario),
    )
    row = cur.fetchone()
    conn.close()

    if not row:
        return None

    try:
        return int(row[0] or 0)
    except Exception:
        return None


# ----------------------------
# Unsubscribe link helpers (signed)
# ----------------------------
def _hmac_sig(station_upper: str, email: str) -> str:
    msg = f"{station_upper}|{email}".encode("utf-8")
    return hmac.new(UNSUBSCRIBE_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_unsubscribe_link(base_url: str, station_upper: str, email: str) -> str:
    if not base_url or not UNSUBSCRIBE_SECRET:
        return ""

    sig = _hmac_sig(station_upper, email)

    parsed = urllib.parse.urlparse(base_url)
    q = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    q.update({"station": station_upper, "email": email, "sig": sig})
    new_query = urllib.parse.urlencode(q)

    rebuilt = parsed._replace(query=new_query)
    return urllib.parse.urlunparse(rebuilt)


# ----------------------------
# Template loading
# ----------------------------
def load_template(template_filename: str) -> str:
    candidates = [
        os.path.join(TEMPLATE_DIR_PRIMARY, template_filename),
        os.path.join(TEMPLATE_DIR_FALLBACK, template_filename),
    ]
    for path in candidates:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read()
        except FileNotFoundError:
            continue
        except Exception:
            logger.exception(f"Could not read message template: {path}")
            return ""
    logger.error(
        f"Message template not found in "
        f"{os.path.join(TEMPLATE_DIR_PRIMARY, template_filename)} or {os.path.join(TEMPLATE_DIR_FALLBACK, template_filename)}"
    )
    return ""


# ----------------------------
# Email sending
# ----------------------------
def send_email(
    station: str,
    subject: str,
    template_filename: str,
    template_vars: dict,
    alert_scenario: str | None = None,
):
    """
    Common email sender.
    - station: lowercase id (db key)
    - subject: email subject line
    - template_filename: which template file to load
    - template_vars: dict used with template.format(...)
    - alert_scenario: if set, increment alert_state.send_count after a successful
      Mailjet send and append the resulting count to camera_monitor.log email lines.
    """
    station = (station or "").strip().lower()
    record = get_recipient(station)

    if not record:
        logger.warning(f"No DB record for {station}")
        return

    email, unsubscribed = record

    if unsubscribed:
        logger.info(f"{station}: user unsubscribed, no email sent")
        return

    station_upper = station.upper()
    unsub_link = build_unsubscribe_link(UNSUB_BASE_URL, station_upper, email)

    tpl = load_template(template_filename)
    if not tpl:
        logger.error(f"{station}: template missing {template_filename}, cannot send email")
        return

    merged = dict(template_vars or {})
    merged.setdefault("station", htmlmod.escape(station_upper))
    merged.setdefault("unsubscribe_link", htmlmod.escape(unsub_link) if unsub_link else "")
    merged.setdefault("unsubscribe_url", htmlmod.escape(unsub_link) if unsub_link else "")
    merged.setdefault("support_contacts", build_support_contacts_html(SUPPORT_EMAILS))

    try:
        body_html = tpl.format(**merged)
    except Exception:
        logger.exception(f"{station}: template formatting failed for {template_filename}")
        return

    message = {
        "From": {"Email": FROM_EMAIL, "Name": FROM_NAME},
        "To": [{"Email": email}],
        "Subject": subject,
        "HTMLPart": body_html,
    }

    # Optional BCC
    if MAILJET_BCC:
        message["Bcc"] = [{"Email": addr} for addr in MAILJET_BCC]

    data = {"Messages": [message]}

    try:
        result = mailjet.send.create(data=data)
        if result.status_code >= 300:
            logger.error(f"{station}: Mailjet error {result.status_code}: {result.json()}")
        else:
            logger.info(f"{station}: email sent: {subject}")

            # Report: email sent (include To and any Bcc).
            # If this is an alert email, record the successful send first so the
            # log line shows the updated alert_state.send_count, e.g. subject="..."(3).
            now = datetime.now(timezone.utc).replace(microsecond=0)
            send_count_suffix = ""
            if alert_scenario:
                record_alert_sent(station, alert_scenario, now)
                send_count = get_alert_send_count(station, alert_scenario)
                if send_count is not None:
                    send_count_suffix = f"({send_count})"

            report_log_line(
                station,
                "email",
                "SENT",
                extra=f'to={email} subject="{subject}"{send_count_suffix}',
                when_utc=now,
            )
            for bcc in MAILJET_BCC:
                report_log_line(
                    station,
                    "email",
                    "SENT",
                    extra=f'bcc={bcc} subject="{subject}"{send_count_suffix}',
                    when_utc=now,
                )
    except Exception:
        logger.exception(f"{station}: Mailjet send failed")


# ----------------------------
# Scenarios
# ----------------------------
class ScenarioCameraStatusDown:
    def __init__(self, timeout_minutes: int):
        self.timeout = timedelta(minutes=timeout_minutes)
        self.offline_since = {}  # station -> datetime when camerastatus first became 0

    def handle_mqtt(self, station: str, metric: str, payload: str, now: datetime):
        if metric != "camerastatus":
            return

        if payload == "0":
            if station not in self.offline_since:
                self.offline_since[station] = now
                logger.warning(f"{station} camerastatus=0 (first seen at {now.isoformat()})")

        elif payload == "1":
            self.offline_since.pop(station, None)
            clear_alert_state(station, "camera_status_down")

    def check_and_alert(self, now: datetime):
        for station, first_offline in list(self.offline_since.items()):
            if (now - first_offline) <= self.timeout:
                continue

            action = should_send_alert_now(station, "camera_status_down", now)

            if action == "auto_unsub":
                mark_station_unsubscribed(station, reason="camera_status_down not resolved after repeats")
                clear_alert_state(station, "camera_status_down", notify_corrected=False)
                self.offline_since.pop(station, None)
                continue

            if action == "skip":
                continue

            time_str = first_offline.strftime("%Y-%m-%d %H:%M:%S UTC")
            send_email(
                station=station,
                subject=f"Camera offline alert: {station.upper()}",
                template_filename=TEMPLATE_CAMERA_ONLY_DOWN,
                template_vars={"time": time_str},
                alert_scenario="camera_status_down",
            )


class ScenarioFullSystemDown:
    def __init__(self, timeout_minutes: int):
        self.timeout = timedelta(minutes=timeout_minutes)
        self.silent_since = {}
        self.global_outage_active = False
        self.global_outage_reason = None

    def _set_global_outage_active(self, now: datetime, reason: str, extra: str):
        """
        Write one camera_monitor.log entry when entering a global outage.
        Do not write repeated OCCURRING lines while the same condition remains active.
        """
        if not self.global_outage_active or self.global_outage_reason != reason:
            if self.global_outage_active and self.global_outage_reason != reason:
                report_log_line(
                    "system",
                    "global_outage",
                    "CORRECTED",
                    extra=f"previous_reason={self.global_outage_reason} new_reason={reason}",
                    when_utc=now,
                )

            self.global_outage_active = True
            self.global_outage_reason = reason
            report_log_line(
                "system",
                "global_outage",
                "OCCURRING",
                extra=extra,
                when_utc=now,
            )

    def _clear_global_outage_if_recovered(self, now: datetime, extra: str):
        """Write one CORRECTED line when leaving global outage mode."""
        if self.global_outage_active:
            report_log_line(
                "system",
                "global_outage",
                "CORRECTED",
                extra=extra,
                when_utc=now,
            )
            self.global_outage_active = False
            self.global_outage_reason = None

    def _build_overdue_silent_stations(self, active, now: datetime):
        """
        Update per-station silence tracking and return stations that are overdue.

        A station is only counted as overdue after it has been silent for the
        configured silence timeout. This avoids treating normal startup, or a
        station that has simply not reported yet in this process, as a mass
        broker outage.
        """
        overdue = []

        for station in active:
            seen = last_seen.get(station)

            if seen and (now - seen) <= self.timeout:
                self.silent_since.pop(station, None)
                clear_alert_state(station, "silence_down")
                continue

            if station not in self.silent_since:
                self.silent_since[station] = seen or now
                continue

            silent_start = self.silent_since[station]

            if (now - silent_start) > self.timeout:
                overdue.append(station)

        return overdue

    def check_and_alert(self, now: datetime):
        active = get_active_stations()

        # -------- Global outage suppression --------
        outage_threshold = timedelta(minutes=GLOBAL_OUTAGE_MINUTES)

        # On startup (last_any_mqtt is None), suppress but DO NOT clear DB state
        # and DO NOT log a global outage yet. The monitor has not seen any MQTT
        # traffic, so there is no meaningful outage/recovery transition to log.
        if last_any_mqtt is None:
            logger.warning(
                "Global MQTT silence: no messages received yet (startup). "
                "Suppressing FullSystemDown only."
            )
            self.silent_since.clear()  # in-memory only
            return

        # After startup, treat extended silence as local/server/broker outage.
        # This catches cases where no MQTT messages at all are reaching the monitor.
        if (now - last_any_mqtt) > outage_threshold:
            mins = (now - last_any_mqtt).total_seconds() / 60.0
            logger.warning(
                f"Global MQTT silence: no messages for {mins:.1f} minutes "
                f"(threshold {GLOBAL_OUTAGE_MINUTES}m). "
                "Suppressing FullSystemDown and clearing silence state."
            )
            self._set_global_outage_active(
                now,
                reason="mqtt_silence",
                extra=f"reason=mqtt_silence minutes={mins:.1f} threshold_minutes={GLOBAL_OUTAGE_MINUTES}",
            )
            self.silent_since.clear()
            for station in active:
                clear_alert_state(station, "silence_down", notify_corrected=False)
            return

        overdue = self._build_overdue_silent_stations(active, now)

        # If a large percentage of active stations are overdue at once, assume
        # this is probably an MQTT/broker/monitoring-path problem. Suppress the
        # individual FullSystemDown emails and log one system-level event instead.
        active_count = len(active)
        overdue_count = len(overdue)
        overdue_percent = (overdue_count / active_count * 100.0) if active_count else 0.0

        if (
            GLOBAL_OUTAGE_STATION_PERCENT > 0
            and active_count > 0
            and overdue_count > 0
            and overdue_percent >= GLOBAL_OUTAGE_STATION_PERCENT
        ):
            logger.warning(
                f"Possible MQTT/broker outage: {overdue_count}/{active_count} "
                f"active stations ({overdue_percent:.1f}%) are overdue for silence_down "
                f"(threshold {GLOBAL_OUTAGE_STATION_PERCENT:.1f}%). "
                "Suppressing individual FullSystemDown emails."
            )
            self._set_global_outage_active(
                now,
                reason="silent_station_percent",
                extra=(
                    f"reason=silent_station_percent silent_stations={overdue_count} "
                    f"active_stations={active_count} percent={overdue_percent:.1f} "
                    f"threshold_percent={GLOBAL_OUTAGE_STATION_PERCENT:.1f}"
                ),
            )
            for station in overdue:
                clear_alert_state(station, "silence_down", notify_corrected=False)
            return

        self._clear_global_outage_if_recovered(
            now,
            extra=(
                f"mqtt_traffic_ok silent_stations={overdue_count} "
                f"active_stations={active_count} percent={overdue_percent:.1f}"
            ),
        )
        # ------------------------------------------

        for station in overdue:
            seen = last_seen.get(station)
            silent_start = self.silent_since.get(station, now)

            action = should_send_alert_now(station, "silence_down", now)

            if action == "auto_unsub":
                mark_station_unsubscribed(station, reason="silence_down not resolved after repeats")
                clear_alert_state(station, "silence_down", notify_corrected=False)
                self.silent_since.pop(station, None)
                continue

            if action == "skip":
                continue

            since_dt = seen or silent_start
            last_seen_str = since_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
            minutes = str(int((now - since_dt).total_seconds() // 60))

            send_email(
                station=station,
                subject=f"Full System offline alert: {station.upper()}",
                template_filename=TEMPLATE_FULL_SYSTEM_DOWN,
                template_vars={
                    "last_seen": last_seen_str,
                    "minutes": minutes,
                    "time": last_seen_str,
                },
                alert_scenario="silence_down",
            )

class ScenarioHasntRebooted:
    def __init__(self, threshold_hours: int):
        self.threshold = timedelta(hours=threshold_hours)

        # Value reported in the MQTT lastboot message
        self.lastboot = {}

        # Time at which this monitor received the lastboot message
        self.lastboot_received = {}

    def _parse_lastboot_utc(self, s: str):
        if not s:
            return None

        s = str(s).strip()

        try:
            return datetime.strptime(
                s,
                "%Y-%m-%d %H:%M:%S"
            ).replace(tzinfo=timezone.utc)
        except Exception:
            pass

        try:
            s2 = s.replace("Z", "+00:00")
            dt = datetime.fromisoformat(s2)

            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)

            return dt
        except Exception:
            return None

    def handle_mqtt(
        self,
        station: str,
        metric: str,
        payload: str,
        now: datetime
    ):
        if metric != "lastboot":
            return

        parsed = self._parse_lastboot_utc(payload)

        if not parsed:
            logger.warning(
                f"{station} lastboot payload could not be parsed: {payload!r}"
            )
            return

        previous = self.lastboot.get(station)

        self.lastboot[station] = parsed
        self.lastboot_received[station] = now

        # A later lastboot value means the station has rebooted.
        if previous and parsed > previous:
            clear_alert_state(station, "hasnt_rebooted")

    def check_and_alert(self, now: datetime):
        # Suppress all reboot checking if the whole MQTT connection is silent.
        if (
            last_any_mqtt is None
            or
            (now - last_any_mqtt)
            > timedelta(minutes=GLOBAL_OUTAGE_MINUTES)
        ):
            logger.warning(
                "Global MQTT silence — suppressing HasntRebooted checks"
            )
            return

        watch = get_reboot_watch_stations()

        for station in watch:
            station_last_seen = last_seen.get(station)

            # Do not issue a reboot alert for a station that is itself offline.
            # Full System Down is the appropriate alert in this situation.
            if (
                station_last_seen is None
                or
                (now - station_last_seen)
                > timedelta(minutes=SILENCE_TIMEOUT_MINUTES)
            ):
                logger.debug(
                    f"{station}: station is silent; "
                    "suppressing HasntRebooted check"
                )
                continue

            lb = self.lastboot.get(station)
            lb_received = self.lastboot_received.get(station)

            if not lb or not lb_received:
                continue

            # The station may have just recovered and started sending other
            # metrics. Wait until it has also supplied a fresh lastboot value.
            if (
                now - lb_received
                > timedelta(minutes=SILENCE_TIMEOUT_MINUTES)
            ):
                logger.debug(
                    f"{station}: lastboot information is stale; "
                    "suppressing HasntRebooted check"
                )
                continue

            age = now - lb

            if age <= self.threshold:
                clear_alert_state(station, "hasnt_rebooted")
                continue

            hours = age.total_seconds() / 3600.0
            lb_str = lb.strftime("%Y-%m-%d %H:%M:%S UTC")

            action = should_send_alert_now(
                station,
                "hasnt_rebooted",
                now
            )

            if action == "auto_unsub":
                mark_station_unsubscribed(
                    station,
                    reason=(
                        "hasnt_rebooted not resolved after repeats"
                    )
                )
                clear_alert_state(
                    station,
                    "hasnt_rebooted",
                    notify_corrected=False
                )
                continue

            if action == "skip":
                continue

            send_email(
                station=station,
                subject=(
                    f"Reboot failure alert: {station.upper()}"
                ),
                template_filename=TEMPLATE_HASNT_REBOOTED,
                template_vars={
                    "lastboot": lb_str,
                    "hours": f"{hours:.2f}",
                },
                alert_scenario="hasnt_rebooted",
            )


class ScenarioLuxmeterDown:
    """
    Scenario D:
      - Listens for metric 'luxmeterstatus'
      - If payload == '0' -> luxmeter down (track first down time)
      - If payload == '1' -> recovered (clear state)
      - ONLY applies to stations where stations.lux = 1 and unsubscribed = 0
      - Sends first alert only after lux_timeout_minutes
      - Uses the shared reminder/escalation logic via alert_state and should_send_alert_now()
    """

    def __init__(self, timeout_minutes: int):
        self.timeout = timedelta(minutes=timeout_minutes)
        self.down_since = {}  # station -> datetime when luxmeterstatus first became 0

    def handle_mqtt(self, station: str, metric: str, payload: str, now: datetime):
        if metric != "luxmeterstatus":
            return

        if payload == "0":
            if station not in self.down_since:
                self.down_since[station] = now
                logger.warning(f"{station} luxmeterstatus=0 (first seen at {now.isoformat()})")

        elif payload == "1":
            self.down_since.pop(station, None)
            clear_alert_state(station, "luxmeter_down")

    def check_and_alert(self, now: datetime):
        watch = get_lux_watch_stations()

        for station in watch:
            since = self.down_since.get(station)
            if not since:
                continue

            # wait for the configured delay, like the other scenarios
            if (now - since) <= self.timeout:
                continue

            action = should_send_alert_now(station, "luxmeter_down", now)

            if action == "auto_unsub":
                mark_station_unsubscribed(station, reason="luxmeter_down not resolved after repeats")
                clear_alert_state(station, "luxmeter_down", notify_corrected=False)
                self.down_since.pop(station, None)
                continue

            if action == "skip":
                continue

            time_str = since.strftime("%Y-%m-%d %H:%M:%S UTC")

            send_email(
                station=station,
                subject=f"Luxmeter offline alert: {station.upper()}",
                template_filename=TEMPLATE_LUXMETER_DOWN,
                template_vars={"time": time_str},
                alert_scenario="luxmeter_down",
            )


# ----------------------------
# MQTT callbacks
# ----------------------------
scenario_a = ScenarioCameraStatusDown(timeout_minutes=TIMEOUT_MINUTES) if ENABLE_SCENARIO_CAMERA_STATUS else None
scenario_b = ScenarioFullSystemDown(timeout_minutes=SILENCE_TIMEOUT_MINUTES) if ENABLE_SCENARIO_SILENCE else None
scenario_c = ScenarioHasntRebooted(threshold_hours=REBOOT_THRESHOLD_HOURS) if ENABLE_SCENARIO_REBOOT else None
scenario_d = ScenarioLuxmeterDown(timeout_minutes=LUX_TIMEOUT_MINUTES) if ENABLE_SCENARIO_LUX else None


def on_connect(client, userdata, flags, rc):
    if rc == 0:
        logger.info("MQTT connected OK")
        client.subscribe(MQTT_TOPIC)
        logger.info(f"Subscribed to {MQTT_TOPIC}")
    else:
        logger.error(f"MQTT connection failed rc={rc}")


def on_disconnect(client, userdata, rc):
    # rc == 0 means clean disconnect
    logger.warning(f"MQTT disconnected rc={rc}")


def on_message(client, userdata, msg):
    try:
        topic = (msg.topic or "").strip()
        payload = msg.payload.decode("utf-8", errors="ignore").strip()

        logger.debug("MQTT RX topic=%s payload=%s", topic, payload[:200])

        parts = topic.split("/")
        if len(parts) < 3:
            return

        if parts[0].lower() != "meteorcams":
            return

        station = (parts[1] or "").strip().lower()
        metric = (parts[2] or "").strip().lower()
        # Ignore retained messages replayed by the broker on subscription.
        # Only live messages count as station activity or update alert scenarios.
        if msg.retain:
            logger.debug("Ignoring retained MQTT message: %s", topic)
            return

        now = datetime.now(timezone.utc)

        global last_any_mqtt
        last_any_mqtt = now

        last_seen[station] = now

        if scenario_a:
            scenario_a.handle_mqtt(station, metric, payload, now)

        if scenario_c:
            scenario_c.handle_mqtt(station, metric, payload, now)

        if scenario_d:
            scenario_d.handle_mqtt(station, metric, payload, now)

    except Exception:
        logger.exception("Error processing MQTT message")


# ----------------------------
# Monitor loop
# ----------------------------
def monitor_loop():
    while True:
        now = datetime.now(timezone.utc)

        if scenario_a:
            scenario_a.check_and_alert(now)

        if scenario_b:
            scenario_b.check_and_alert(now)

        if scenario_c:
            scenario_c.check_and_alert(now)

        if scenario_d:
            scenario_d.check_and_alert(now)

        time.sleep(CHECK_INTERVAL)


# ----------------------------
# Main
# ----------------------------
def main():
    # --- Hardening / debug: log resolved paths ---
    logger.info(f"BASE_DIR={BASE_DIR}")
    logger.info(f"CONFIG_FILE={CONFIG_FILE}")
    logger.info(f"DB_PATH={DB_PATH}")
    logger.info(f"TEMPLATE_DIR_PRIMARY={TEMPLATE_DIR_PRIMARY}")
    logger.info(f"TEMPLATE_DIR_FALLBACK={TEMPLATE_DIR_FALLBACK}")
    logger.info(f"REPORT_LOG_PATH={REPORT_LOG_PATH}")
    # --------------------------------------------

    logger.info(
        f"Timeout minutes={TIMEOUT_MINUTES}, silence timeout minutes={SILENCE_TIMEOUT_MINUTES}, "
        f"global outage minutes={GLOBAL_OUTAGE_MINUTES}, "
        f"global outage station percent={GLOBAL_OUTAGE_STATION_PERCENT:.1f}, "
        f"reboot threshold hours={REBOOT_THRESHOLD_HOURS}, "
        f"check interval seconds={CHECK_INTERVAL}"
    )
    logger.info(
        f"Scenarios enabled: camera_status={ENABLE_SCENARIO_CAMERA_STATUS} "
        f"silence={ENABLE_SCENARIO_SILENCE} reboot={ENABLE_SCENARIO_REBOOT} lux={ENABLE_SCENARIO_LUX}"
    )
    logger.info(f"Fault-corrected emails enabled: {ENABLE_FAULT_CORRECTED_EMAIL}")

    if MAILJET_BCC:
        logger.info(f"Mailjet BCC enabled ({len(MAILJET_BCC)} recipient(s))")
    else:
        logger.info("Mailjet BCC not configured")

    ensure_alert_state_table()

    client = mqtt.Client()

    # Route paho-mqtt internal logging through our logger (respects config.ini log level)
    client.enable_logger(logger)

    # TLS: HiveMQ Cloud on port 8883 requires TLS
    if MQTT_TLS:
        try:
            client.tls_set()  # uses system CA certs
            client.tls_insecure_set(MQTT_TLS_INSECURE)
            logger.info(f"MQTT TLS enabled (insecure={MQTT_TLS_INSECURE})")
        except Exception:
            logger.exception("Failed to configure MQTT TLS")
            raise

    if MQTT_USER:
        client.username_pw_set(MQTT_USER, MQTT_PASS)

    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    client.on_message = on_message

    logger.info(f"Connecting to MQTT host={MQTT_HOST} port={MQTT_PORT} topic={MQTT_TOPIC}")

    try:
        client.connect(MQTT_HOST, MQTT_PORT, 60)
    except Exception:
        logger.exception("MQTT connect() threw an exception")
        raise

    client.loop_start()

    logger.info("Camera monitor started (MQTT loop running)")
    monitor_loop()


if __name__ == "__main__":
    main()
