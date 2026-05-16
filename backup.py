#!/usr/bin/env python3
import argparse
import hashlib
import hmac
import os
import sqlite3
import struct
import sys
import time
import zlib
from datetime import datetime
from pathlib import Path

BACKUP_DIR = Path(__file__).parent / ".db_backups"
META_DB = BACKUP_DIR / "metadata.db"
PID_FILE = BACKUP_DIR / "backup_daemon.pid"


def init_backup_dir():
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)


def init_meta_db():
    conn = sqlite3.connect(META_DB)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            db_path TEXT NOT NULL,
            backup_path TEXT NOT NULL,
            backup_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            backup_type TEXT NOT NULL,
            size INTEGER NOT NULL,
            compressed BOOLEAN DEFAULT 0,
            encrypted BOOLEAN DEFAULT 0,
            page_count INTEGER,
            page_hashes TEXT,
            sha256 TEXT NOT NULL,
            parent_id INTEGER,
            FOREIGN KEY (parent_id) REFERENCES backups (id)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            db_path TEXT NOT NULL,
            interval_hours INTEGER NOT NULL,
            last_run TIMESTAMP,
            compressed BOOLEAN DEFAULT 0,
            encrypted BOOLEAN DEFAULT 0,
            encryption_key TEXT,
            incremental BOOLEAN DEFAULT 0,
            keep_count INTEGER DEFAULT 10
        )
    """)
    conn.commit()
    return conn


def derive_key(password: str, salt: bytes = None) -> tuple:
    if salt is None:
        salt = os.urandom(16)
    password_bytes = password.encode('utf-8')
    key = hashlib.pbkdf2_hmac('sha256', password_bytes, salt, 100000, dklen=32)
    return key, salt


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    result = bytearray()
    key_len = len(key)
    for i, byte in enumerate(data):
        result.append(byte ^ key[i % key_len])
    return bytes(result)


def xor_decrypt(data: bytes, key: bytes) -> bytes:
    return xor_encrypt(data, key)


def gzip_compress(data: bytes) -> bytes:
    compressed = zlib.compress(data, level=9, wbits=31)
    return compressed


def gzip_decompress(data: bytes) -> bytes:
    return zlib.decompress(data, wbits=31)


def get_db_page_info(db_path: str) -> tuple:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("PRAGMA page_count")
    page_count = cursor.fetchone()[0]
    cursor.execute("PRAGMA page_size")
    page_size = cursor.fetchone()[0]
    cursor.execute("PRAGMA integrity_check")
    integrity_result = cursor.fetchone()[0]
    if integrity_result != "ok":
        raise Exception(f"Database integrity check failed: {integrity_result}")
    page_hashes = []
    with open(db_path, 'rb') as f:
        header = f.read(100)
        for i in range(min(page_count, 10)):
            page_data = f.read(page_size)
            if len(page_data) == page_size:
                page_hash = hashlib.sha256(page_data).hexdigest()
                page_hashes.append(page_hash)
    conn.close()
    return page_count, ",".join(page_hashes)


def compare_page_hashes(old_hashes_str: str, new_hashes_str: str) -> bool:
    if not old_hashes_str or not new_hashes_str:
        return True
    old_hashes = old_hashes_str.split(",")
    new_hashes = new_hashes_str.split(",")
    min_len = min(len(old_hashes), len(new_hashes))
    for i in range(min_len):
        if old_hashes[i] != new_hashes[i]:
            return True
    return len(old_hashes) != len(new_hashes)


def do_backup(args):
    init_backup_dir()
    meta_conn = init_meta_db()
    db_path = Path(args.db)
    if not db_path.exists():
        print(f"Error: Database file {args.db} not found")
        sys.exit(1)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_type = "incremental" if args.incremental else "full"
    backup_filename = f"{db_path.stem}_{timestamp}_{backup_type}.bak"
    backup_path = BACKUP_DIR / backup_filename
    parent_id = None
    with open(args.db, 'rb') as f:
        original_data = f.read()
    new_page_count, new_page_hashes = get_db_page_info(args.db)
    if args.incremental:
        cursor = meta_conn.cursor()
        cursor.execute("""
            SELECT id, page_count, page_hashes FROM backups
            WHERE db_path = ? ORDER BY backup_time DESC LIMIT 1
        """, (str(db_path.absolute()),))
        last_backup = cursor.fetchone()
        if last_backup:
            parent_id, old_page_count, old_page_hashes = last_backup
            if not compare_page_hashes(old_page_hashes, new_page_hashes) and old_page_count == new_page_count:
                print("No changes detected, skipping incremental backup")
                return
            backup_data = original_data
        else:
            backup_type = "full"
            backup_filename = f"{db_path.stem}_{timestamp}_{backup_type}.bak"
            backup_path = BACKUP_DIR / backup_filename
            backup_data = original_data
    else:
        backup_data = original_data
    if args.compress:
        backup_data = gzip_compress(backup_data)
    salt = None
    if args.encrypt:
        password = input("Enter encryption password: ")
        key, salt = derive_key(password)
        backup_data = xor_encrypt(backup_data, key)
    sha256_hash = hashlib.sha256(backup_data).hexdigest()
    with open(backup_path, 'wb') as f:
        if args.encrypt and salt:
            f.write(salt)
        f.write(backup_data)
    backup_size = backup_path.stat().st_size
    cursor = meta_conn.cursor()
    cursor.execute("""
        INSERT INTO backups (db_path, backup_path, backup_type, size, 
                            compressed, encrypted, page_count, page_hashes, sha256, parent_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (str(db_path.absolute()), str(backup_path), backup_type, backup_size,
          args.compress, args.encrypt, new_page_count, new_page_hashes, sha256_hash, parent_id))
    meta_conn.commit()
    if args.keep:
        rotate_backups(meta_conn, str(db_path.absolute()), args.keep)
    print(f"Backup created: {backup_path}")
    print(f"Type: {backup_type}, Size: {backup_size} bytes")
    if args.compress:
        print("Compressed: Yes")
    if args.encrypt:
        print("Encrypted: Yes")
    meta_conn.close()


def rotate_backups(meta_conn, db_path: str, keep_count: int):
    cursor = meta_conn.cursor()
    cursor.execute("""
        SELECT id, backup_path FROM backups
        WHERE db_path = ? ORDER BY backup_time DESC
    """, (db_path,))
    backups = cursor.fetchall()
    if len(backups) > keep_count:
        for backup in backups[keep_count:]:
            backup_id, backup_path = backup
            Path(backup_path).unlink(missing_ok=True)
            cursor.execute("DELETE FROM backups WHERE id = ?", (backup_id,))
    meta_conn.commit()


def do_restore(args):
    init_backup_dir()
    meta_conn = init_meta_db()
    cursor = meta_conn.cursor()
    if args.time:
        target_time = datetime.strptime(args.time, "%Y%m%d_%H%M%S")
        cursor.execute("""
            SELECT backup_path, compressed, encrypted FROM backups
            WHERE backup_time <= ? ORDER BY backup_time DESC LIMIT 1
        """, (target_time,))
    else:
        cursor.execute("""
            SELECT backup_path, compressed, encrypted FROM backups
            ORDER BY backup_time DESC LIMIT 1
        """)
    result = cursor.fetchone()
    if not result:
        print("No backup found")
        sys.exit(1)
    backup_path, compressed, encrypted = result
    with open(backup_path, 'rb') as f:
        backup_data = f.read()
    if encrypted:
        salt = backup_data[:16]
        backup_data = backup_data[16:]
        password = input("Enter decryption password: ")
        key, _ = derive_key(password, salt)
        backup_data = xor_decrypt(backup_data, key)
    if compressed:
        backup_data = gzip_decompress(backup_data)
    output_path = args.output if args.output else "restored.db"
    with open(output_path, 'wb') as f:
        f.write(backup_data)
    print(f"Database restored to: {output_path}")
    meta_conn.close()


def do_list(args):
    init_backup_dir()
    meta_conn = init_meta_db()
    cursor = meta_conn.cursor()
    cursor.execute("""
        SELECT backup_time, backup_type, size, compressed, encrypted, backup_path
        FROM backups ORDER BY backup_time DESC
    """)
    backups = cursor.fetchall()
    if not backups:
        print("No backups found")
        return
    print(f"{'Time':<20} {'Type':<12} {'Size':<10} {'Flags':<10} {'Path'}")
    print("-" * 80)
    for backup in backups:
        backup_time, backup_type, size, compressed, encrypted, path = backup
        flags = []
        if compressed:
            flags.append("C")
        if encrypted:
            flags.append("E")
        flags_str = ",".join(flags) if flags else "-"
        time_str = datetime.fromisoformat(backup_time).strftime("%Y-%m-%d %H:%M:%S")
        print(f"{time_str:<20} {backup_type:<12} {size:<10} {flags_str:<10} {path}")
    meta_conn.close()


def do_verify(args):
    init_backup_dir()
    meta_conn = init_meta_db()
    cursor = meta_conn.cursor()
    if args.backup_id:
        cursor.execute("""
            SELECT backup_path, sha256, encrypted FROM backups WHERE id = ?
        """, (args.backup_id,))
    else:
        cursor.execute("""
            SELECT backup_path, sha256, encrypted FROM backups
            ORDER BY backup_time DESC LIMIT 1
        """)
    result = cursor.fetchone()
    if not result:
        print("No backup found")
        sys.exit(1)
    backup_path, stored_hash, encrypted = result
    with open(backup_path, 'rb') as f:
        backup_data = f.read()
    current_hash = hashlib.sha256(backup_data).hexdigest()
    if current_hash == stored_hash:
        print(f"✓ Backup integrity verified")
        print(f"  Path: {backup_path}")
        print(f"  SHA256: {current_hash}")
    else:
        print(f"✗ Backup integrity check FAILED!")
        print(f"  Path: {backup_path}")
        print(f"  Expected: {stored_hash}")
        print(f"  Actual:   {current_hash}")
        sys.exit(1)
    meta_conn.close()


def run_schedule_task(schedule):
    schedule_id, db_path, interval_hours, compressed, encrypted, key_str, incremental, keep_count = schedule
    db_path_obj = Path(db_path)
    if not db_path_obj.exists():
        return
    import subprocess
    cmd = [sys.executable, sys.argv[0], "backup", "--db", db_path]
    if compressed:
        cmd.append("--compress")
    if incremental:
        cmd.append("--incremental")
    if keep_count:
        cmd.extend(["--keep", str(keep_count)])
    subprocess.run(cmd, capture_output=True)


def run_daemon(interval_hours: int = None):
    init_backup_dir()
    meta_conn = init_meta_db()
    if interval_hours:
        cursor = meta_conn.cursor()
        cursor.execute("SELECT 1 FROM schedules LIMIT 1")
        if not cursor.fetchone():
            print("No schedule configured. Use 'schedule' command first.")
            sys.exit(1)
    print(f"Daemon started with PID: {os.getpid()}")
    print(f"PID file: {PID_FILE}")
    while True:
        cursor = meta_conn.cursor()
        cursor.execute("""
            SELECT id, db_path, interval_hours, last_run, compressed, encrypted,
                   encryption_key, incremental, keep_count
            FROM schedules
        """)
        schedules = cursor.fetchall()
        for schedule in schedules:
            schedule_id, db_path, interval_hrs, last_run = schedule[:4]
            now = datetime.now()
            if last_run:
                last_run_time = datetime.fromisoformat(last_run)
                hours_since = (now - last_run_time).total_seconds() / 3600
                if hours_since < interval_hrs:
                    continue
            run_schedule_task(schedule)
            cursor.execute("""
                UPDATE schedules SET last_run = CURRENT_TIMESTAMP WHERE id = ?
            """, (schedule_id,))
            meta_conn.commit()
        time.sleep(60)


def do_schedule(args):
    init_backup_dir()
    meta_conn = init_meta_db()
    if args.list:
        cursor = meta_conn.cursor()
        cursor.execute("""
            SELECT db_path, interval_hours, last_run, compressed, encrypted,
                   incremental, keep_count FROM schedules
        """)
        schedules = cursor.fetchall()
        if not schedules:
            print("No schedules configured")
            return
        print(f"{'DB Path':<30} {'Interval(h)':<12} {'Last Run':<20} {'Flags'}")
        print("-" * 80)
        for sched in schedules:
            db_path, interval, last_run, compressed, encrypted, inc, keep = sched
            flags = []
            if compressed:
                flags.append("C")
            if encrypted:
                flags.append("E")
            if inc:
                flags.append("I")
            flags_str = ",".join(flags) if flags else "-"
            last_run_str = last_run or "Never"
            print(f"{db_path:<30} {interval:<12} {last_run_str:<20} {flags_str}")
        return
    if args.daemon:
        if PID_FILE.exists():
            print("Daemon already running")
            sys.exit(1)
        pid = os.fork()
        if pid > 0:
            print(f"Daemon started, PID: {pid}")
            with open(PID_FILE, 'w') as f:
                f.write(str(pid))
            sys.exit(0)
        os.setsid()
        pid = os.fork()
        if pid > 0:
            sys.exit(0)
        try:
            run_daemon(args.hours)
        finally:
            if PID_FILE.exists():
                os.remove(PID_FILE)
        return
    if args.stop:
        if not PID_FILE.exists():
            print("No daemon running")
            return
        with open(PID_FILE, 'r') as f:
            pid = int(f.read().strip())
        try:
            os.kill(pid, 15)
            print(f"Daemon (PID {pid}) stopped")
        except ProcessLookupError:
            print(f"Daemon (PID {pid}) not running")
        if PID_FILE.exists():
            os.remove(PID_FILE)
        return
    if not args.db or not args.hours:
        print("Error: --db and --hours are required for scheduling")
        sys.exit(1)
    db_path = Path(args.db)
    if not db_path.exists():
        print(f"Error: Database file {args.db} not found")
        sys.exit(1)
    encryption_key = None
    if args.encrypt:
        password = input("Enter encryption password: ")
        encryption_key = password
    cursor = meta_conn.cursor()
    cursor.execute("DELETE FROM schedules WHERE db_path = ?", (str(db_path.absolute()),))
    cursor.execute("""
        INSERT INTO schedules (db_path, interval_hours, compressed, encrypted,
                               encryption_key, incremental, keep_count)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (str(db_path.absolute()), args.hours, args.compress, args.encrypt,
          encryption_key, args.incremental, args.keep or 10))
    meta_conn.commit()
    print(f"Schedule created for {args.db}")
    print(f"Interval: every {args.hours} hours")
    if args.compress:
        print("Compression: enabled")
    if args.encrypt:
        print("Encryption: enabled")
    if args.incremental:
        print("Incremental: enabled")
    print(f"Keep last: {args.keep or 10} backups")
    meta_conn.close()


def main():
    parser = argparse.ArgumentParser(description="SQLite Database Backup Manager")
    subparsers = parser.add_subparsers(dest="command", required=True)
    backup_parser = subparsers.add_parser("backup", help="Backup database")
    backup_parser.add_argument("--db", required=True, help="Database file path")
    backup_parser.add_argument("--compress", action="store_true", help="Compress backup")
    backup_parser.add_argument("--encrypt", action="store_true", help="Encrypt backup")
    backup_parser.add_argument("--incremental", action="store_true", help="Incremental backup")
    backup_parser.add_argument("--keep", type=int, help="Number of backups to keep")
    restore_parser = subparsers.add_parser("restore", help="Restore database")
    restore_parser.add_argument("--time", help="Target time (YYYYMMDD_HHMMSS)")
    restore_parser.add_argument("--output", help="Output file path (default: restored.db)")
    list_parser = subparsers.add_parser("list", help="List all backups")
    verify_parser = subparsers.add_parser("verify", help="Verify backup integrity")
    verify_parser.add_argument("--backup-id", type=int, help="Backup ID to verify")
    schedule_parser = subparsers.add_parser("schedule", help="Schedule automatic backups")
    schedule_parser.add_argument("--db", help="Database file path")
    schedule_parser.add_argument("--hours", type=int, help="Interval in hours")
    schedule_parser.add_argument("--compress", action="store_true", help="Compress backups")
    schedule_parser.add_argument("--encrypt", action="store_true", help="Encrypt backups")
    schedule_parser.add_argument("--incremental", action="store_true", help="Incremental backups")
    schedule_parser.add_argument("--keep", type=int, help="Number of backups to keep")
    schedule_parser.add_argument("--list", action="store_true", help="List schedules")
    schedule_parser.add_argument("--daemon", action="store_true", help="Run as daemon")
    schedule_parser.add_argument("--stop", action="store_true", help="Stop daemon")
    args = parser.parse_args()
    if args.command == "backup":
        do_backup(args)
    elif args.command == "restore":
        do_restore(args)
    elif args.command == "list":
        do_list(args)
    elif args.command == "verify":
        do_verify(args)
    elif args.command == "schedule":
        do_schedule(args)


if __name__ == "__main__":
    main()
