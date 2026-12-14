#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ==========================================================================
#  משל הכספת — מפת הקובץ
# ==========================================================================
#   1) דלת הכניסה   : ה-imports והקבועים (כללי הכספת).
#   2) הפקיד        : VaultError (מגיש תלונות ברורות בעברית).
#   3) השומר        : _read_all / _write_all (סוגר את הדלת תמיד).
#   4) המגרסה       : _remove_plain (דורס את המסמך המקורי באפסים).
#   5) מכונת ההצפנה : derive_key (הופך את הסיסמה למפתח).
#   6) הכספת עצמה   : lock / unlock (AES-GCM).
#   7) המזכירה      : main / argparse (מקבלת את הלקוח).
#   8) מתג ההפעלה   : if __name__ == "__main__" (כספת עובדת רק כשמדליקים
#                     אותה ישירות — לא כשמישהו רק "מציץ" ב-import).
# ==========================================================================

"""vault_guard.py - כלי הגנהל מקומי על קובץ סודות (Blue Team).

פעולות:
  lock   <secrets_file>   - מצפין קובץ גלוי לקובץ .vault ומאניק את המקור.
  unlock <vault_file>     - מפענח את ה-.vault ומדפיס את התוכן למסך.

מנגנונים:
  * Argon2id (argon2-cffi) לגזירת מפתח מ-Passphrase  -> memory-hard, עמיד ל-GPU.
  * AES-256-GCM (cryptography)  -> AEAD: סודיות + שלמות + אימות (anti-tamper).
  * Salt אקראי (16B) ו-Nonce אקראי (12B) לכל הצפנה -> מונע טבלאות מוכנות
    ודליפת דפוסים בין שני קבצים מוצפנים של אותו מקור.

פורמט הקובץ המוצפן (HEADER_MAGIC):
  [4B MAGIC "VG1\\x00"] [1B version] [1B kdf-id] [2B salt_len] [salt]
  [2B nonce_len] [nonce] [ciphertext+tag]

הערה אבטחתית: מחיקת הקובץ הגלוי (os.remove) אינה "wipe" פיזי מלא, במיוחד
על SSD. רמת ההגנה תלויה גם בהרשאות השרת.
"""

# ---------------------------------------------------------------- (1) דלת הכניסה
# ה-imports = מפתחות הכספת. בלעדיהם אין לנו כלים לנעול, לקרוא או לבקש סיסמה.
import os            # מפתחדלת: בדיקת קבצים, מחיקה, סנכרון לדיסק (os.fsync).
import sys           # מפתחלדלת: פלט רגיל מול פלט שגיאה, ו-exit code.
import getpass       # מפתחלדלת: קריאת סיסמה בלי להדפיס אותה למסך.
import secrets       # מפתחדלת: אקראיות קריפטוגרפית ל-Salt ול-Nonce.
import argparse      # מפתחלדלת: קליטת פקודה מהמשתמש (lock/unlock).

from argon2.low_level import hash_secret_raw, Type  # מפתחלמכנון: Argon2id הגולמי.
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # מפתחלכספת: AES-GCM.

# --- (1) כללי הכספת: הקבועים ---
MAGIC   = b"VG1\x00"     # תג הכספת: 4 בייטים שמזהים "זה קובץ vault שלנו".
VERSION = 1              # מספר הגרסה של מבנה הכספת (לתאימות בעתיד).
KDF_ID_ARGON2ID = 1      # קוד שיטת גזירת המפתח (1 = Argon2id).

SALT_LEN  = 16           # "המלח" האקראי — 16 בייט, נכתב לכספת עצמה.
NONCE_LEN = 12           # ה"חץ" החד-פעמי של AES-GCM — 12 בייט סטנדרטיים.
KEY_LEN   = 32           # אורך המפתח: 32 בייט = AES-256 (המנעול החזק ביותר).

# פרמטרים ל-Argon2id - מינימום מומלץ OWASP (19 MiB, t=2, p=1)
ARGON_TIME_COST   = 2        # "כמה סיבובי מפתח" — 2 (מינימום OWASP).
ARGON_MEMORY_COST = 19456    # כמה זיכרון כל גזירה דורשת — KiB, כלומר 19 MiB.
ARGON_PARALLELISM = 1        # כמה "מסלולי" עבודה במקביל — 1 (הגנה מפני GPU).

IO_CHUNK = 65536         # גודל "פרוסה" לניקוי הקובץ: 64KB בכל פעם.

# ---------------------------------------------------------------- (2) הפקיד
# VaultError = הפקיד שמגיש בפנינו תלונה ברורה, לא "קוד שגיאה" טכני.
class VaultError(Exception):
    """שגיאת אפליקציה - מוצגת למשתמש בלי stack trace."""


# ---------------------------------------------------------------- (3) השומרים
# _read_all = השומר שפותח את הדלת, מוציא את התיבה, וסגור אחריו (with).
def _read_all(path: str) -> bytes:
    try:                                   # מנסה את המפתח...
        with open(path, "rb") as f:        # פותח "rb" — בייטים גולמיים, לא טקסט.
            return f.read()                # קורא את כל התיבה בבת אחת.
    except FileNotFoundError:              # דלת בלי חדר? אין קובץ!
        raise VaultError(f"הקובץ לא נמצא: {path}")
    except OSError as e:                   # תקלה טכנית אחרת בפתיחה/קריאה.
        raise VaultError(f"שגיאה בקריאה של {path}: {e}")


# _write_all = השומר שמכניס את התיבה לחדר וסוגר את הדלת אחריו.
def _write_all(path: str, data: bytes) -> None:
    with open(path, "wb") as f:            # "wb" — כותב בייטים בדיוק, בלי המרות.
        f.write(data)                      # מניח את התיבה במקומה.


# ---------------------------------------------------------------- (4) המגרסה
# _remove_plain = המגרסה: דורסת את המסמך המקורי באפסים, ואז זורקת אותו.
def _remove_plain(path: str) -> None:
    """מחיקה "טובה ככל האפשר": דריסה באפסים ואז הסרה.

    לא מהווה wipe פיזי מובטח (SSD/COW), אך מצמצם חשיפה.
    """
    try:                                   # מנסה לגרוס...
        size = os.path.getsize(path)       # כמה "נייר" יש לדרוס?
        with open(path, "r+b") as f:       # "r+b" — קריאה+כתיבה, לא חותך את הקובץ.
            zeros = b"\x00" * IO_CHUNK     # "טוש" אפסים בגודל פרוסה.
            left = size                     # כמה בייטים נותרו לדרוס.
            while left > 0:                # כל עוד יש נייר...
                n = min(left, IO_CHUNK)    # לוקחים פרוסה בגודל שלא עולה על היתר.
                f.write(zeros[:n])         # דורסים את הפרוסה באפסים.
                left -= n                  # מעדכנים את היתר.
            f.flush()                      # מרוקנים את הבאפר של פייתון אל ה-OS.
            os.fsync(f.fileno())           # מחייבים את ה-OS לכתוב לדיסק.
        os.remove(path)                    # עכשיו זורקים את הקובץ עצמו.
    except OSError as e:                   # אם הגריסה נכשלה...
        raise VaultError(f"הצפנה הצליחה, אך מחיקת המקור נכשלה ({e}). מחק/י ידנית: {path}")


# ---------------------------------------------------------------- (5) מכונת ההצפנה
# derive_key = מכונה שמקבלת את הסיסמה + המלח, ומפיקה מפתח-כספת חזק.
def derive_key(passphrase: str, salt: bytes) -> bytes:
    """גוזר מפתח AES-256 מ-Passphrase באמצעות Argon2id."""
    if not passphrase:                     # אם הכניסו סיסמה ריקה...
        raise VaultError("סיסמת מאסטר ריקה אינה אפשרית.")
    try:                                   # מנסה להריץ את המכונה...
        return hash_secret_raw(            # hash_secret_raw = הפלט "הגולמי" (בייטים).
            secret=passphrase.encode("utf-8"),  # הסיסמה — הופכת לבייטים (UTF-8).
            salt=salt,                     # המלח האקראי — מה שהופך כל מפתח לייחודי.
            time_cost=ARGON_TIME_COST,     # כמה סיבובים — כמה "עבודה".
            memory_cost=ARGON_MEMORY_COST, # כמה זיכרון — מה שמאיט גם GPU.
            parallelism=ARGON_PARALLELISM, # כמה מסלולים במקביל.
            hash_len=KEY_LEN,              # אורך הפלט — 32 בייט (AES-256).
            type=Type.ID,                  # Type.ID = Argon2id — השיטה המומלצת.
        )
    except Exception as e:  # noqa: BLE001 - גבול API חיצוני
        raise VaultError(f"כשל בגזירת מפתח: {e}")


# ---------------------------------------------------------------- (6) אריזה ופריקה
# pack_vault = "מלחין" את הכספת: שם את המלח והחץ ליד התיבה, עם תג זיהוי.
def pack_vault(salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    header = bytearray()                   # "מגירה ריקה" שמצטברת בייטים.
    header += MAGIC                        # מוסיפים את תג הכספת.
    header += bytes([VERSION, KDF_ID_ARGON2ID])  # מוסיפים גרסה + שיטת KDF.
    header += len(salt).to_bytes(2, "big") + salt    # אורך המלח (2 בייט) + המלח.
    header += len(nonce).to_bytes(2, "big") + nonce  # אורך החץ (2 בייט) + החץ.
    return bytes(header) + ciphertext      # סוגרים את המגירה: מגירה + התיבה.


# unpack_vault = "פותח" את הכספת: קורא את תג הזיהוי, המלח והחץ בחזרה.
def unpack_vault(blob: bytes):
    if len(blob) < len(MAGIC) + 2 + 2 + 2:  # קטן מדי אפילו למגירה ריקה?
        raise VaultError("הקובץ קטן מדי או פגום (header חסר).")
    if blob[: len(MAGIC)] != MAGIC:         # התג לא תואם? זו לא כספת שלנו.
        raise VaultError("הקובץ אינו בפורמט vault מוכר (MAGIC שגוי).")

    off = len(MAGIC)                        # המצביע מונח מיד אחרי התג.
    version   = blob[off]; off += 1         # קוראים את הגרסה ומתקדמים בייט אחד.
    kdf_id    = blob[off]; off += 1         # קוראים את שיטת ה-KDF ומתקדמים.
    if version != VERSION:                  # גרסה לא מוכרת?
        raise VaultError(f"גרסת פורמט לא נתמכת: {version}")
    if kdf_id != KDF_ID_ARGON2ID:           # שיטת KDF לא מוכרת?
        raise VaultError(f"alg KDF לא נתמך: {kdf_id}")

    salt_len = int.from_bytes(blob[off:off + 2], "big"); off += 2  # אורך המלח.
    salt = blob[off:off + salt_len]; off += salt_len               # המלח עצמו.
    nonce_len = int.from_bytes(blob[off:off + 2], "big"); off += 2 # אורך החץ.
    nonce = blob[off:off + nonce_len]; off += nonce_len            # החץ עצמו.

    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN:  # אורכים שגויים?
        raise VaultError("אורכי salt/nonce אינם תקינים - הקובץ פגום.")
    ciphertext = blob[off:]                 # כל מה שנשאר = התיבה המוצפנת.
    if len(ciphertext) < 16:  # תג GCM מינימלי   # קצר מדי אפילו לתג?
        raise VaultError("payload קצר מדי - הקובץ פגום או נחתך.")
    return salt, nonce, ciphertext          # מחזירים את שלושת החלקים.


# ---------------------------------------------------------------- (7) הכספת עצמה
# lock = סגירת הכספת: קורא את התיבה, מצפין אותה, ומוחק את המקור הגלוי.
def lock(src_path: str, passphrase: str) -> str:
    if not os.path.isfile(src_path):        # אין קובץ מקור? אין מה לנעול.
        raise VaultError(f"קובץ המקור לא נמצא: {src_path}")

    vault_path = src_path + ".vault" if not src_path.endswith(".vault") else src_path + ".new"  # נתיב הכספת.
    # מניעת דריסה שקטה של vault קיים
    if os.path.exists(vault_path):          # כבר יש כספת כזו?
        raise VaultError(f"קובץ ה-vault כבר קיים: {vault_path} (הסר/י אותו קודם).")

    plaintext = _read_all(src_path)         # השומר מוציא את התיבה מהחדר הגלוי.

    salt  = secrets.token_bytes(SALT_LEN)   # מלח חדש ואקראי לחלוטין בכל נעילה.
    nonce = secrets.token_bytes(NONCE_LEN)  # חץ חדש ואקראי לחלוטין בכל נעילה.
    key   = derive_key(passphrase, salt)    # המכונה מפיקה מפתח מהסיסמה והמלח.

    try:                                    # מנסה להצפין...
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)  # סוגר: תוכן מוצפן + תג.
    except Exception as e:  # noqa: BLE001
        raise VaultError(f"כשל בהצפנה: {e}")

    _write_all(vault_path, pack_vault(salt, nonce, ciphertext))  # השומר מכניס את הכספת החדשה.

    # אימות: הקובץ נכתב ונקרא בחזרה (best-effort)
    _read_all(vault_path)                   # בדיקת עשן: הכספת נקראת בחזרה.

    # מחיקת המקור הגלוי - רק אחרי שהצפנה נשמרה בהצלחה
    _remove_plain(src_path)                 # המגרסה מרסקת את המסמך הגלוי.
    return vault_path                       # מחזירים את נתיב הכספת.


# ---------------------------------------------------------------- (7) פתיחת הכספת
# unlock = פתיחת הכספת: קורא, מאמת, ומחזיר את התוכן המקורי.
def unlock(vault_path: str, passphrase: str) -> bytes:
    blob = _read_all(vault_path)            # השומר מוציא את הכספת מהחדר.
    salt, nonce, ciphertext = unpack_vault(blob)  # הפותח מפרק את הכספת לחלקיה.
    key = derive_key(passphrase, salt)      # המכונה מפיקה את המפתח מהסיסמה.

    try:                                    # מנסה לפתוח...
        return AESGCM(key).decrypt(nonce, ciphertext, None)  # אימות + פענוח בבת אחת.
    except Exception:                       # המפתח לא מתאים, או שהקופסה נפרצה.
        # cryptography זורק InvalidTag גם לסיסמה שגויה וגם לשיבוב -
        # במכוון אין הבחנה בינהם (זה מה ש-AEAD מבטיח).
        raise VaultError(                   # הפקיד מגיש תלונה — ולא מפרט יותר מדי.
            "הסיסמה שגויה או שהקובץ שונה/פגום (אימות נכשל). "
            "הפעולה בוטלה ולא פוענח דבר."
        )


# ---------------------------------------------------------------- (7) המזכירה
# _read_passphrase = המזכירה מבקשת את הסיסמה — בלי שתשמע את חדר ההמתנה.
def _read_passphrase(from_stdin: bool) -> str:
    """קורא סיסמה. כברירת מחדל ב-TTY ללא הדפסה.

    with --passphrase-stdin קורא שורה אחת מ-stdin (לבדיקות/אוטומציה בלבד -
    שים לב שהסיסמה עלולה להישמר בהיסטוריה/לוגים).
    """
    if from_stdin:                          # במצב אוטומציה: קורא שורה אחת.
        line = sys.stdin.readline()         # לוקח שורה מהקלט.
        return line.rstrip("\r\n")          # מסיר סוף-שורה (Windows/Linux).
    return getpass.getpass("סיסמת מאסטר: ") # במצב רגיל: קורא בלי להדפיס.


# _confirm_overwrite = המזכירה שואלת "בטוח?" לפני שהיא דורסת מסמך קיים.
def _confirm_overwrite(path: str, assume_yes: bool) -> None:
    if os.path.exists(path) and not assume_yes:  # הקובץ קיים ואין אישור מוקדם?
        ans = input(f"זהירות: '{path}' קיים. לדרוס? (y/N): ").strip().lower()  # שאלת אישור.
        if ans != "y":                      # לא אישרו?
            raise VaultError("בוטל.")       # המזכירה עוצרת את התהליך.


# main = דלפק הקבלה: מקבל את הלקוח, מבין מה הוא רוצה, ומפנה לחדר הנכון.
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(          # "שלט" עם שם הכלי ותיאורו.
        prog="vault_guard.py",
        description="כלי נעילה והצפנה מקומי לקובץ סודות (AES-GCM + Argon2id).",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)  # "תפריט" של שתי פעולות.

    p_lock = sub.add_parser("lock", help="הצפנת קובץ סודות ובמחיקת המקור הגלוי")  # הפעולה "lock".
    p_lock.add_argument("path", help="נתיב לקובץ הגלוי (למשל prod_secrets.txt)")  # נתיב הקובץ.
    p_lock.add_argument("-y", "--yes", action="store_true", help="דריסה ללא אישור")  # דגל "כן לדרוס".
    p_lock.add_argument("--passphrase-stdin", action="store_true",
                        help="קריאת הסיסמה משורה אחת ב-stdin (אוטומציה בלבד)")  # סיסמה מ-stdin.

    p_un = sub.add_parser("unlock", help="פענוח מאומת והדפסה למסך")  # הפעולה "unlock".
    p_un.add_argument("path", help="נתיב לקובץ ה-.vault")  # נתיב הכספת.
    p_un.add_argument("-o", "--out", help="אם רוצים לכתוב לקובץ במקום למסך")  # פלט לקובץ.
    p_un.add_argument("--passphrase-stdin", action="store_true",
                      help="קריאת הסיסמה משורה אחת ב-stdin (אוטומציה בלבד)")  # סיסמה מ-stdin.

    args = ap.parse_args(argv)              # קורא ובודק את מה שהלקוח ביקש.

    try:                                    # כל ניהול הכספת בעטיפה בטוחה...
        passphrase = _read_passphrase(args.passphrase_stdin)  # מבקש את הסיסמה.
        if not passphrase:                  # סיסמה ריקה?
            raise VaultError("לא הוזנה סיסמה.")
        if args.cmd == "lock":              # אם ביקשו לנעול...
            vp = lock(args.path, passphrase)  # מפעיל את חדר הנעילה.
            print(f"[OK] הקובץ הוצפן נשמר: {vp}")  # מדווח על הכספת שנוצרה.
            print(f"[OK] המקור הגלוי נמחק: {args.path}")  # מדווח שהמקור נמחק.
        elif args.cmd == "unlock":          # אם ביקשו לפתוח...
            data = unlock(args.path, passphrase)  # מפעיל את חדר הפתיחה.
            if args.out:                    # אם ביקשו פלט לקובץ...
                _confirm_overwrite(args.out, assume_yes=False)  # שאלת אישור לדריסה.
                with open(args.out, "wb") as f:  # פותח קובץ פלט לכתיבה בייטים.
                    f.write(data)           # כותב את התוכן שפוענח.
                print(f"[OK] פוענח ונכתב אל: {args.out}")  # מדווח.
            else:                           # אחרת — מדפיס למסך.
                sys.stdout.write(data.decode("utf-8", errors="replace"))  # בייטים → טקסט.
                if not data.endswith(b"\n"):  # אין שורה חדשה בסוף?
                    sys.stdout.write("\n")    # מוסיף אחת, לתצוגה נקייה.
        return 0                            # הצלחה — exit code 0.
    except VaultError as e:                 # הפקיד שלנו דיווח על בעיה...
        print(f"[BLOCKED] {e}", file=sys.stderr)  # מדפיס ל-stderr (לא ל-stdout).
        return 1                            # כישלון — exit code 1.
    except KeyboardInterrupt:               # המשתמש עצר (Ctrl+C)...
        print("\n[!] בוטל.", file=sys.stderr)  # מודיע על ביטול.
        return 130                          # exit code סטנדרטי ל-Ctrl+C.


# ---------------------------------------------------------------- (8) מתג ההפעלה
if __name__ == "__main__":                  # רק כשמדליקים את הכספת ישירות...
    raise SystemExit(main())                # מפעיל את הדלפק ומחזיר את ה-exit code.
