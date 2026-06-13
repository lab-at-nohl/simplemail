#!/usr/bin/env python3
"""
IMAP Benutzer Matrix via doveadm (Quotas + Last-Login) + LDAP Abgleich
+ Sieve-Quota (Speicherplatz + Dateianzahl)
"""

import subprocess
import os
import re
import json
from datetime import datetime, timezone
from ldap3 import Server, Connection, ALL, MODIFY_REPLACE

# ─── Konfiguration ────────────────────────────────────────────────────────────
VERBOSE          = False                            # False = keine Textausgaben

LDAP_SOCKET      = "ldapi://%2frun%2fslapd.socket"
LDAP_HOST        = "localhost"
LDAP_PORT        = 389
LDAP_BASE_DN     = "ou=metadata,ou=mail,ou=config,dc=mail,dc=local"
LDAP_BIND_DN     = "cn=mail-admin,dc=mail,dc=local"
LDAP_BIND_PW     = ""

# ─── LDAP Attribute (Konstanten) ───────────────────────────────────────────────
# Quota-Attribute (doveadm)
LDAP_ATTR_QUOTA_BYTES       = "mailSizeBytes"           # Aktuelle Nutzung (Bytes)
LDAP_ATTR_QUOTA_LIMIT_BYTES = "mailQuotaBytes"          # Quota-Limit (Bytes)
LDAP_ATTR_QUOTA_MESSAGES    = "mailSizeCount"           # Aktuelle Nutzung (Mails)
LDAP_ATTR_QUOTA_LIMIT_MSGS  = "mailQuotaMessages"       # Quota-Limit (Mails)

# Sieve-Attribute (neu)
LDAP_ATTR_SIEVE_BYTES       = "sieveSizeBytes"          # Speicherplatz (Bytes)
LDAP_ATTR_SIEVE_MESSAGES    = "sieveSizeCount"          # Dateianzahl (Sieve-Skripte)

# Last-Login Attribute
LDAP_ATTR_LAST_LOGIN        = "mailLastLogin"           # LDAP Generalizedtime

# ─── Shell-Befehle (Konstanten) ────────────────────────────────────────────────

# Imap Benutzer Basis
LAST_LOGIN_BASE             = "/var/imap/users"

# Sieve-Verzeichnis Basis
SIEVE_BASE_DIR              = "/srv/imap/users"

# Befehl für Sieve-Speicherplatz (du -s -b in Bytes)
CMD_SIEVE_BYTES = lambda user: (
    f"du -s -b --exclude='tmp' --exclude='active.*' "
    f"{SIEVE_BASE_DIR}/{user}/Sievedir 2>/dev/null | awk '{{print $1}}'"
)

# Befehl für Sieve-Dateianzahl (Anzahl nicht-active Skripte)
CMD_SIEVE_COUNT = lambda user: (
    f"find {SIEVE_BASE_DIR}/{user}/Sievedir/ -type f "
    f"-not -name 'active.*' 2>/dev/null | wc -l"
)

# ──────────────────────────────────────────────────────────────────────────────
import syslog

def log(msg: str, level: int = syslog.LOG_INFO) -> None:
    """
    Gibt Meldungen aus wenn VERBOSE aktiviert ist.
    Bei VERBOSE=False werden Fehler und Warnungen ins Syslog (facility mail) geschrieben.
    """
    if VERBOSE:
        print(msg)
    else:
        # Fehlerlevel anhand des Nachrichteninhalts bestimmen
        if "[FEHLER]" in msg:
            level = syslog.LOG_ERR
        elif "[WARNUNG]" in msg:
            level = syslog.LOG_WARNING
        # Nur Fehler und Warnungen ins Syslog schreiben
        if level in (syslog.LOG_ERR, syslog.LOG_WARNING):
            syslog.openlog(
                ident="imap-ldap-sync",
                logoption=syslog.LOG_PID,
                facility=syslog.LOG_MAIL
            )
            syslog.syslog(level, msg.strip())
            syslog.closelog()

def get_imap_users() -> list[str]:
    """Liest alle IMAP-Benutzer via doveadm aus (nicht json, da Anzeige-Bug in doveadm)."""
    try:
        result = subprocess.run(
            ["doveadm", "user", "*"],
            capture_output=True, text=True, check=True
        )
        users = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        return users
    except subprocess.CalledProcessError as e:
        log(f"[FEHLER] doveadm user: {e.stderr}")
        return []

def ldap_connect() -> Connection | None:
    """
    Erstellt eine LDAP-Verbindung.
    Primär via Unix-Socket (ldapi://), Fallback auf TCP (LDAP_HOST:LDAP_PORT).
    """
    attempts = [
        ("Socket", Server(LDAP_SOCKET, get_info=ALL)),
        ("TCP",    Server(LDAP_HOST, port=LDAP_PORT, get_info=ALL)),
    ]
    for method, server in attempts:
        try:
            conn = Connection(
                server,
                user=LDAP_BIND_DN,
                password=LDAP_BIND_PW,
                auto_bind=True
            )
            log(f"🔗 LDAP-Verbindung ({method}): {server.host}")
            return conn
        except Exception as e:
            log(f"[WARNUNG] LDAP-Verbindung via {method} fehlgeschlagen: {e}")
    log("[FEHLER] Keine LDAP-Verbindung möglich (Socket + TCP fehlgeschlagen).")
    return None

def get_quota(user: str) -> dict:
    """
    Liest Quota-Informationen für einen Benutzer via doveadm -f json.
    Gibt dict mit 'quota_bytes', 'limit_bytes', 'quota_messages', 'limit_messages' zurück.
    """
    quota = {
        "quota_bytes": None, 
        "limit_bytes": None,
        "quota_messages": None, 
        "limit_messages": None
    }
    try:
        result = subprocess.run(
            ["doveadm", "-f", "json", "quota", "get", "-u", user],
            capture_output=True, text=True, check=True
        )
        data = json.loads(result.stdout)
        # doveadm liefert eine Liste von Objekten je Quota-Typ:
        # [{"type": "STORAGE", "value": "1234", ...}, {"type": "MESSAGE", ...}]
        for entry in data:
            qtype = entry.get("type", "").upper()
            if qtype == "STORAGE":
                try:
                    quota["quota_bytes"] = int(entry.get("value", 0)) * 1024
                except (ValueError, TypeError):
                    quota["quota_bytes"] = 0
                try:
                    quota["limit_bytes"] = int(entry.get("limit", 0)) * 1024
                except (ValueError, TypeError):
                    quota["limit_bytes"] = 0
            elif qtype == "MESSAGE":
                try:
                    quota["quota_messages"] = int(entry.get("value", 0))
                except (ValueError, TypeError):
                    quota["quota_messages"] = 0
                try:
                    quota["limit_messages"] = int(entry.get("limit", 0))
                except (ValueError, TypeError):
                    quota["limit_messages"] = 0
    except subprocess.CalledProcessError as e:
        log(f"[WARNUNG] doveadm quota für {user}: {e.stderr.strip()}")
    except (json.JSONDecodeError, KeyError) as e:
        log(f"[WARNUNG] doveadm quota JSON-Parsing für {user}: {e}")
    return quota

def get_sieve_quota(user: str) -> dict:
    """
    Liest Sieve-Quota-Informationen für einen Benutzer.
    
    Rückgabewert:
      - sieve_bytes: Speicherplatz in Bytes (du -s -b, exkl. tmp + active.*)
      - sieve_count: Anzahl Sieve-Skripte (exkl. active.*)
    """
    sieve_quota = {"sieve_bytes": None, "sieve_count": None}
    
    # ── Sieve-Speicherplatz auslesen ─────────────────────────────────────────
    try:
        cmd_bytes = CMD_SIEVE_BYTES(user)
        result = subprocess.run(
            cmd_bytes, 
            shell=True, 
            capture_output=True, 
            text=True, 
            timeout=10
        )
        if result.returncode == 0 and result.stdout.strip():
            try:
                sieve_quota["sieve_bytes"] = int(result.stdout.strip())
            except ValueError:
                log(f"[WARNUNG] Sieve-Bytes für {user}: Ungültiges Format '{result.stdout.strip()}'")
        else:
            # Verzeichnis existiert möglicherweise nicht oder ist leer → 0 Bytes
            sieve_quota["sieve_bytes"] = 0
    except subprocess.TimeoutExpired:
        log(f"[WARNUNG] Sieve-Bytes für {user}: Timeout beim du-Befehl")
    except Exception as e:
        log(f"[WARNUNG] Sieve-Bytes für {user}: {e}")
    
    # ── Sieve-Dateianzahl auslesen ──────────────────────────────────────────
    try:
        cmd_count = CMD_SIEVE_COUNT(user)
        result = subprocess.run(
            cmd_count, 
            shell=True, 
            capture_output=True, 
            text=True, 
            timeout=10
        )
        if result.returncode == 0 and result.stdout.strip():
            try:
                sieve_quota["sieve_count"] = int(result.stdout.strip())
            except ValueError:
                log(f"[WARNUNG] Sieve-Count für {user}: Ungültiges Format '{result.stdout.strip()}'")
        else:
            sieve_quota["sieve_count"] = 0
    except subprocess.TimeoutExpired:
        log(f"[WARNUNG] Sieve-Count für {user}: Timeout beim find-Befehl")
    except Exception as e:
        log(f"[WARNUNG] Sieve-Count für {user}: {e}")
    
    return sieve_quota

def get_last_login(user: str) -> int | None:
    """
    Liest den last-login Unix-Timestamp aus der Datei
    /srv/imap/users/<user>/last-login.
    Sucht nach dem Eintrag unter dem Schlüssel 'shared/<user>/imap/extern'.
    """
    filepath = os.path.join(LAST_LOGIN_BASE, user, "last-login")
    if not os.path.isfile(filepath):
        log(f"[INFO] Keine last-login Datei für {user}: {filepath}")
        return None
    target_key = f"shared/{user}/imap/extern"
    found_key  = False
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if found_key:
                    parts = line.split()
                    ts_str = parts[-1] if parts else None
                    try:
                        return int(ts_str)
                    except (ValueError, TypeError):
                        log(f"[WARNUNG] Ungültiger Timestamp für {user}: {line}")
                        return None
                if line.strip() == target_key or line.strip().startswith(target_key):
                    found_key = True
    except OSError as e:
        log(f"[FEHLER] Datei lesen für {user}: {e}")
    if not found_key:
        log(f"[INFO] Schlüssel '{target_key}' nicht gefunden für {user}")
    return None

def unix_to_ldap_time(timestamp: int | None) -> str | None:
    """Konvertiert Unix-Timestamp → YYYYMMDDHHMMSSZ (UTC, LDAP Generalizedtime)."""
    if timestamp is None:
        return None
    try:
        dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        return dt.strftime("%Y%m%d%H%M%SZ")
    except (OSError, OverflowError, ValueError) as e:
        log(f"[WARNUNG] Zeitkonvertierung fehlgeschlagen für {timestamp}: {e}")
        return None

def build_matrix(users: list[str]) -> list[dict]:
    """Erstellt die Matrix mit allen Benutzerdaten (Quota, Sieve, Last-Login)."""
    matrix = []
    total  = len(users)
    for i, user in enumerate(users, 1):
        log(f"  [{i:>4}/{total}] Verarbeite: {user}")
        quota        = get_quota(user)
        sieve_quota  = get_sieve_quota(user)
        last_login   = get_last_login(user)
        matrix.append({
            "user":              user,
            # doveadm Quota
            "quota_bytes":       quota["quota_bytes"],
            "limit_bytes":       quota["limit_bytes"],
            "quota_messages":    quota["quota_messages"],
            "limit_messages":    quota["limit_messages"],
            # Sieve Quota (neu)
            "sieve_bytes":       sieve_quota["sieve_bytes"],
            "sieve_count":       sieve_quota["sieve_count"],
            # Last-Login
            "last_login_unix":   last_login,
            "last_login_ldap":   unix_to_ldap_time(last_login),
        })
    return matrix

def sync_ldap(matrix: list[dict]) -> None:
    """
    Gleicht die Matrix mit dem LDAP-Server ab.
    Aktualisiert vorhandene Einträge; legt neue mit objectClass top+simplemail an.
    Bei neuen Einträgen wird mailUserDN aus ou=people,ou=tine20 ergänzt.
    
    Aktualisiert folgende LDAP-Attribute:
      - Doveadm Quota: mailSizeBytes, mailQuotaBytes, mailSizeCount, mailQuotaMessages
      - Sieve Quota: mailSieveSizeBytes, mailSieveCount
      - Last-Login: mailLastLogin
    """
    PEOPLE_BASE = "ou=people,ou=tine20,dc=i-t-cloud,dc=de"
    conn = ldap_connect()
    if conn is None:
        return
    for entry in matrix:
        user = entry["user"]
        dn   = f"cn={user},{LDAP_BASE_DN}"
        
        # Attribute zusammenstellen (nur setzen wenn Wert vorhanden)
        attributes = {}
        
        # ── doveadm Quota-Attribute ─────────────────────────────────────────
        if entry["quota_bytes"] is not None:
            attributes[LDAP_ATTR_QUOTA_BYTES] = str(entry["quota_bytes"])
        if entry["limit_bytes"] is not None:
            attributes[LDAP_ATTR_QUOTA_LIMIT_BYTES] = str(entry["limit_bytes"])
        if entry["quota_messages"] is not None:
            attributes[LDAP_ATTR_QUOTA_MESSAGES] = str(entry["quota_messages"])
        if entry["limit_messages"] is not None:
            attributes[LDAP_ATTR_QUOTA_LIMIT_MSGS] = str(entry["limit_messages"])
        
        # ── Sieve Quota-Attribute (neu) ────────────────────────────────────
        if entry["sieve_bytes"] is not None:
            attributes[LDAP_ATTR_SIEVE_BYTES] = str(entry["sieve_bytes"])
        if entry["sieve_count"] is not None:
            attributes[LDAP_ATTR_SIEVE_MESSAGES] = str(entry["sieve_count"])
        
        # ── Last-Login Attribute ────────────────────────────────────────────
        if entry["last_login_ldap"] is not None:
            attributes[LDAP_ATTR_LAST_LOGIN] = entry["last_login_ldap"]
        
        # Prüfen ob Eintrag existiert
        conn.search(LDAP_BASE_DN, f"(cn={user})", attributes=["cn"])
        if conn.entries:
            # ── Vorhandenen Eintrag aktualisieren ────────────────────────────
            if attributes:
                changes = {
                    attr: [(MODIFY_REPLACE, [val])]
                    for attr, val in attributes.items()
                }
                success = conn.modify(dn, changes)
                status  = "✅ aktualisiert" if success else f"❌ Fehler: {conn.result['description']}"
            else:
                status = "⏭️  keine Daten zum Aktualisieren"
        else:
            # ── mailUserDN aus ou=people,ou=tine20 ermitteln ─────────────────
            mail_user_dn = None
            conn.search(PEOPLE_BASE, f"(uid={user})", attributes=["dn"])
            if conn.entries:
                mail_user_dn = conn.entries[0].entry_dn
                log(f"  [INFO] mailUserDN gefunden für {user}: {mail_user_dn}")
            else:
                log(f"  [WARNUNG] Kein People-Eintrag gefunden für {user} in {PEOPLE_BASE}")
            
            # ── Neuen Eintrag anlegen (objectClass: top + simplemail) ─────────
            new_attrs = {"cn": user, **attributes}
            if mail_user_dn:
                new_attrs["mailUserDN"] = mail_user_dn
            success = conn.add(dn, ["top", "simplemail"], new_attrs)
            status  = "➕ angelegt" if success else f"❌ Fehler: {conn.result['description']}"
        
        log(f"  LDAP [{user}]: {status}")
    conn.unbind()
    log("\n🔒 LDAP-Verbindung getrennt.")

def cleanup_ldap(matrix: list[dict]) -> None:
    """
    Löscht LDAP-Einträge unter LDAP_BASE_DN, deren cn (=Benutzername)
    nicht mehr in der aktuellen IMAP-Benutzerliste (matrix) vorkommt.
    """
    conn = ldap_connect()
    if conn is None:
        return
    
    # Alle aktuellen IMAP-User als Set für schnellen Vergleich
    active_users = {entry["user"] for entry in matrix}
    
    # Alle vorhandenen LDAP-Einträge unter LDAP_BASE_DN laden
    conn.search(LDAP_BASE_DN, "(cn=*)", attributes=["cn"])
    if not conn.entries:
        log("  [INFO] Keine LDAP-Einträge zum Prüfen gefunden.")
        conn.unbind()
        return
    
    deleted = 0
    skipped = 0
    for ldap_entry in conn.entries:
        cn = str(ldap_entry["cn"])
        dn = ldap_entry.entry_dn
        if cn not in active_users:
            success = conn.delete(dn)
            if success:
                log(f"  🗑️  Gelöscht: {dn}")
                deleted += 1
            else:
                log(f"  ❌ Fehler beim Löschen von {dn}: {conn.result['description']}")
        else:
            skipped += 1
    
    log(f"\n  📊 Cleanup: {deleted} gelöscht, {skipped} behalten.")
    conn.unbind()
    log("🔒 LDAP-Verbindung (cleanup) getrennt.")

def print_matrix(matrix: list[dict]) -> None:
    """Gibt die Matrix formatiert auf der Konsole aus."""
    log("\n" + "═" * 115)
    log(f"{'Benutzer':<20} {'Quota (B)':>13} {'Mails':>8} {'Sieve (B)':>13} {'Sieve#':>8} {'Last Login':>22}")
    log("─" * 115)
    for row in matrix:
        qb = f"{row['quota_bytes']:,}"     if row['quota_bytes']    is not None else "–"
        qm = str(row['quota_messages'])    if row['quota_messages'] is not None else "–"
        sb = f"{row['sieve_bytes']:,}"     if row['sieve_bytes']    is not None else "–"
        sc = str(row['sieve_count'])       if row['sieve_count']    is not None else "–"
        ll = row['last_login_ldap']        if row['last_login_ldap'] is not None else "–"
        log(f"  {row['user']:<18} {qb:>13} {qm:>8} {sb:>13} {sc:>8} {ll:>22}")
    log("═" * 115)
    log(f"  Gesamt: {len(matrix)} Benutzer\n")

# ─── Hauptprogramm ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    log("🔍 Lese IMAP-Benutzer via doveadm...")
    users = get_imap_users()
    if not users:
        log("[FEHLER] Keine Benutzer gefunden. Abbruch.")
        exit(1)
    log(f"✅ {len(users)} Benutzer gefunden.\n")
    
    log("📊 Erstelle Matrix...")
    matrix = build_matrix(users)
    print_matrix(matrix)
    
    log("🔄 Starte LDAP-Abgleich...")
    sync_ldap(matrix)
    
    log("🧹 Starte LDAP-Cleanup...")
    cleanup_ldap(matrix)
    
    log("\n✅ Fertig.")

