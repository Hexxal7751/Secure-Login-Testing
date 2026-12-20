"""Branded HTML (and matching plain-text) email layouts for codes and security alerts."""
import html as _html

BRAND = "Secure Login Testing"


def _e(value):
    return _html.escape(str(value), quote=True)


def _layout(preheader, title, inner, site_url, note):
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(title)}</title></head>
<body style="margin:0;padding:0;background:#f4f1fc;">
<span style="display:none;max-height:0;overflow:hidden;opacity:0;">{_e(preheader)}</span>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f1fc;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#ffffff;border-radius:16px;overflow:hidden;border:1px solid #e4dcf7;">
<tr><td style="background:#1d1637;padding:22px 28px;color:#ffffff;font:700 18px/1.2 Arial,Helvetica,sans-serif;"><span style="color:#d946ef;">&#9679;</span>&nbsp; Security Portal</td></tr>
<tr><td style="padding:28px;font:15px/1.6 Arial,Helvetica,sans-serif;color:#1d1637;">{inner}</td></tr>
<tr><td style="padding:18px 28px;background:#faf8ff;border-top:1px solid #e4dcf7;font:12px/1.5 Arial,Helvetica,sans-serif;color:#6b6489;">{_e(note)}<br>{_e(BRAND)} &middot; <a href="{_e(site_url)}" style="color:#6d28d9;">{_e(site_url)}</a></td></tr>
</table></td></tr></table></body></html>"""


def code_email(code, what, minutes, site_url):
    """(plain text, HTML) for a one-time code email."""
    text = (f"Your verification code is {code}\n\nUse it to {what}. It expires in {minutes} minutes.\n\n"
            "If you didn't ask for this, you can ignore this email.")
    inner = (
        '<h1 style="margin:0 0 8px;font:700 22px/1.3 Arial,Helvetica,sans-serif;color:#1d1637;">Your verification code</h1>'
        f'<p style="margin:0 0 4px;">Use this code to {_e(what)}. It expires in {int(minutes)} minutes.</p>'
        '<div style="margin:22px 0;padding:18px;text-align:center;background:#f4f1fc;border:1px dashed #a78bfa;'
        'border-radius:12px;font:700 30px/1 \'Courier New\',monospace;letter-spacing:6px;color:#4c1d95;">'
        f'{_e(code)}</div>'
        '<p style="margin:0;color:#6b6489;font-size:13px;">Never share this code. We will never ask you for it.</p>')
    return text, _layout(f"Your code is {code}", "Your verification code", inner, site_url,
                         "You received this because someone used your email address. If it wasn't you, ignore this message.")


def alert_email(what, when, details, site_url):
    """(plain text, HTML) for a security alert. details = [(label, value), ...]"""
    lines = "".join(f"{label}: {value}\n" for label, value in details)
    text = (f"{what}\n\nWhen (UTC): {when}\n{lines}\nIf this was you, no action is needed.\n"
            "If it wasn't, reset your password and review your passkeys and signed-in devices right away.")
    rows = "".join(
        f'<tr><td style="padding:4px 12px 4px 0;color:#6b6489;font-size:13px;">{_e(label)}</td>'
        f'<td style="padding:4px 0;font-size:13px;">{_e(value)}</td></tr>'
        for label, value in [("When (UTC)", when), *details])
    inner = (
        '<h1 style="margin:0 0 10px;font:700 22px/1.3 Arial,Helvetica,sans-serif;color:#9f1239;">Security alert</h1>'
        f'<p style="margin:0 0 14px;">{_e(what)}</p>'
        f'<table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 0 16px;">{rows}</table>'
        '<p style="margin:0 0 8px;">If this was you, no action is needed.</p>'
        '<p style="margin:0;padding:12px 14px;background:#fff1f2;border-radius:10px;color:#9f1239;font-size:13px;">'
        "If it wasn&#39;t you, reset your password and review your passkeys and signed-in devices right away.</p>")
    return text, _layout(what, "Security alert", inner, site_url,
                         "This is an automatic security notice for your account.")


# END OF emails.py