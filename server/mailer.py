"""Outbound email. Uses SMTP if SMTP_HOST is set; otherwise messages stay in the
`outbox` table (visible in the dashboard) so nothing is silently lost in dev."""
import os, smtplib, ssl
from email.message import EmailMessage
import db


def send(c, tenant_id, to, subject, body, sender_name="Workmate Secure 360"):
    c.execute("INSERT INTO outbox(tenant_id,to_email,subject,body,created_at) VALUES(?,?,?,?,?)",
              (tenant_id, to, subject, body, db.now()))
    oid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    c.commit()
    host = os.environ.get("SMTP_HOST")
    if not host:
        print(f"[mail:outbox] to={to} subject={subject}")
        return False
    try:
        m = EmailMessage()
        m["From"] = f"{sender_name} <{os.environ.get('SMTP_FROM', 'no-reply@localhost')}>"
        m["To"], m["Subject"] = to, subject
        m.set_content(body)
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=15) as s:
            s.starttls(context=ssl.create_default_context())
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
            s.send_message(m)
        c.execute("UPDATE outbox SET sent=1 WHERE id=?", (oid,))
        c.commit()
        return True
    except Exception as e:
        print("[mail] send failed:", e)
        return False
