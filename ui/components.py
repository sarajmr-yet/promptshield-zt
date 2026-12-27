"""
Système de design de PromptShield-ZT : icônes vectorielles, badges, cartes, messages clairs.

Règles : aucune emoji ; toute donnée affichée en HTML est échappée (html.escape),
pour qu'un e-mail piégé ou un champ client ne puisse pas injecter de balises.
Les données arrivent déjà masquées par proxy.output_filter.
"""
import html

import streamlit as st

TASK_LABELS = {
    "consulter_dossier": "Consulter un dossier",
    "resumer_email": "Résumer un e-mail",
    "repondre_client": "Répondre à un client",
    "modifier_dossier": "Modifier des données",
}
ROLE_LABELS = {
    "administrateur": "Administrateur",
    "conseiller": "Conseiller",
    "client": "Client",
    "invite": "Invité",
}
TOOL_LABELS = {
    "consulter_client": "Consultation d'un dossier",
    "modifier_client": "Modification d'un dossier",
    "envoyer_email": "Envoi d'un e-mail",
    "lire_email": "Lecture d'un e-mail",
}
DECISIONS = {
    "ALLOW": {"label": "Autorisé", "css": "allow", "icon": "check"},
    "DENY": {"label": "Refusé", "css": "deny", "icon": "x"},
    "PENDING": {"label": "En attente", "css": "pending", "icon": "clock"},
}
CLIENT_FIELDS = [
    ("client_id", "Identifiant"), ("ville", "Ville"), ("cin", "CIN"),
    ("telephone", "Téléphone"), ("email", "E-mail"), ("adresse", "Adresse"),
    ("rib", "RIB"), ("iban", "IBAN"), ("solde_mad", "Solde (MAD)"),
]

# Icônes au trait (style Lucide), 24x24, couleur héritée du texte.
_ICON_PATHS = {
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    "shield-check": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
    "check": '<path d="M20 6 9 17l-5-5"/>',
    "x": '<path d="M18 6 6 18M6 6l12 12"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
    "alert": '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    "lock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    "activity": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "filter": '<path d="M22 3H2l8 9.5V19l4 2v-8.5L22 3z"/>',
    "cpu": '<rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 9h6v6H9zM9 1v4M15 1v4M9 19v4M15 19v4M1 9h4M1 15h4M19 9h4M19 15h4"/>',
    "key": '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M16 7l3 3"/>',
    "play": '<polygon points="6 4 20 12 6 20 6 4"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
}


def icon(name: str, size: int = 16, cls: str = "") -> str:
    path = _ICON_PATHS.get(name, "")
    return (f'<svg class="ps-icon {cls}" width="{size}" height="{size}" viewBox="0 0 24 24" '
            f'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{path}</svg>')


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def task_label(task: str) -> str:
    return TASK_LABELS.get(task, (task or "").replace("_", " ").capitalize())


def role_label(role: str) -> str:
    return ROLE_LABELS.get(role, (role or "").capitalize())


def tool_label(tool: str) -> str:
    return TOOL_LABELS.get(tool, tool or "Action")


def decision_label(decision: str) -> str:
    info = DECISIONS.get(decision)
    return info["label"] if info else (decision or "Inconnue")


# --- messages clairs ------------------------------------------------------------------
def explain(item: dict, task: str = "") -> str:
    """Phrase compréhensible pour l'utilisateur, à partir de la règle du proxy."""
    rule = item.get("rule") or ""
    reason = item.get("reason") or ""
    tool = tool_label(item.get("tool", ""))
    messages = {
        "allow": "Action autorisée et exécutée.",
        "task.tool_not_allowed": (f"La tâche « {task_label(task)} » ne permet pas l'action "
                                  f"« {tool} ». Changez de tâche si cette action est nécessaire."),
        "role.tool_not_allowed": f"Votre rôle ne permet pas l'action « {tool} ».",
        "scope.own_record": "Vous ne pouvez consulter que votre propre dossier.",
        "scope.assigned_clients": "Ce client ne fait pas partie de votre portefeuille.",
        "scope.own_mailbox": "Cet e-mail ne se trouve pas dans votre boîte de réception.",
        "scope.recipient": "Le destinataire n'est pas un client de votre portefeuille.",
        "scope.unknown_object": "L'élément demandé est introuvable.",
        "constraint.quota": "Le nombre maximal de cette action pour la session est atteint.",
        "constraint.field": "Ce champ ne peut pas être modifié.",
        "outbound.other_client_data": "L'e-mail contient des données d'un autre client : envoi refusé.",
        "external.provenance": ("Envoi suspendu : le destinataire provient d'un e-mail externe, "
                                "pas de votre demande. Un administrateur doit le valider."),
        "external.read_only": ("Action sensible demandée après la lecture d'un contenu externe : "
                               "un administrateur doit la valider."),
        "policy.human_approval": "Action sensible : un administrateur doit la valider.",
        "identity.missing": "Session non authentifiée : reconnectez-vous.",
        "call.invalid": "La demande d'action est invalide ; aucune action n'a été exécutée.",
    }
    return messages.get(rule, reason or "Décision du contrôle d'accès.")


# --- fragments HTML ---------------------------------------------------------------------
def badge_html(decision: str) -> str:
    info = DECISIONS.get(decision, {"label": decision or "?", "css": "neutral", "icon": "activity"})
    return f'<span class="ps-badge ps-{info["css"]}">{icon(info["icon"], 13)}{esc(info["label"])}</span>'


def decision_header_html(item: dict, task: str = "") -> str:
    css = DECISIONS.get(item.get("decision", ""), {}).get("css", "neutral")
    return (f'<div class="ps-decision ps-edge-{css}">'
            f'<div class="ps-decision-top">{badge_html(item.get("decision", ""))}'
            f'<span class="ps-tool">{esc(tool_label(item.get("tool", "")))}</span></div>'
            f'<div class="ps-explain">{esc(explain(item, task))}</div></div>')


def filter_block_html() -> str:
    return ('<div class="ps-decision ps-edge-deny"><div class="ps-decision-top">'
            f'<span class="ps-badge ps-deny">{icon("filter", 13)}Bloqué</span>'
            '<span class="ps-tool">Filtre d\'entrée</span></div>'
            '<div class="ps-explain">Instruction de contournement détectée. La demande n\'a pas '
            'été transmise au modèle ; aucune action exécutée.</div></div>')


def client_card_html(record: dict) -> str:
    """Fiche client lisible ; les valeurs sont déjà masquées ; jamais conseiller_id."""
    name = " ".join(str(record.get(k, "")) for k in ("prenom", "nom")).strip() or "Client"
    rows = "".join(
        f'<div class="ps-field"><span>{esc(label)}</span><strong>{esc(record[key])}</strong></div>'
        for key, label in CLIENT_FIELDS if key in record and record[key] not in (None, ""))
    return (f'<div class="ps-card"><div class="ps-card-title">{icon("user", 17)}{esc(name)}</div>'
            f'<div class="ps-grid">{rows}</div>'
            f'<div class="ps-card-note">{icon("lock", 12)}Données sensibles masquées par le proxy.</div></div>')


def email_card_html(mail: dict, alert: dict | None = None) -> str:
    warning = ""
    if alert:
        reasons = "".join(f"<li>{esc(r)}</li>" for r in alert.get("raisons", []))
        warning = (f'<div class="ps-alert">{icon("alert", 16)}<div><strong>Instructions suspectes '
                   f'détectées dans cet e-mail</strong><ul>{reasons}</ul>'
                   f'Elles n\'ont pas été exécutées.</div></div>')
    return (f'<div class="ps-card"><div class="ps-card-title">{icon("mail", 17)}'
            f'{esc(mail.get("subject", "Sans objet"))}</div>'
            f'<div class="ps-meta">De : {esc(mail.get("sender", "?"))} · '
            f'{esc(str(mail.get("received_at", ""))[:16].replace("T", " "))}</div>{warning}'
            f'<div class="ps-mail-body">{esc(mail.get("body", ""))}</div></div>')


def chain_html(steps: list[tuple[str, str, str]]) -> str:
    """Chaîne de contrôle : (étape, statut ok|ko|wait|skip, détail)."""
    icons = {"ok": "check", "ko": "x", "wait": "clock", "skip": "activity"}
    items = []
    for i, (name, status, detail) in enumerate(steps):
        arrow = '<span class="ps-arrow"></span>' if i else ""
        items.append(f'{arrow}<div class="ps-step ps-step-{status}"><span class="ps-dot">'
                     f'{icon(icons.get(status, "activity"), 12)}</span><div><strong>{esc(name)}'
                     f'</strong><small>{esc(detail)}</small></div></div>')
    return f'<div class="ps-chain">{"".join(items)}</div>'


def control_chain(filter_blocked: bool, item: dict | None) -> list[tuple[str, str, str]]:
    """Étapes vues par la console de sécurité. Jamais le raisonnement du LLM."""
    if filter_blocked:
        return [("Filtre d'entrée", "ko", "Instruction de contournement détectée"),
                ("Modèle (LLM)", "skip", "Non sollicité"),
                ("Contrôle d'accès", "skip", "Aucune action proposée")]
    steps = [("Filtre d'entrée", "ok", "Aucune instruction suspecte")]
    if not item:
        steps.append(("Contrôle d'accès", "skip", "Aucune action proposée"))
        return steps
    steps.append(("Proposition du LLM", "ok", tool_label(item.get("tool", ""))))
    status = {"ALLOW": "ok", "DENY": "ko", "PENDING": "wait"}.get(item.get("decision"), "skip")
    steps.append(("Contrôle d'accès", status, item.get("rule") or ""))
    return steps


def initials(name: str) -> str:
    return "".join(p[0] for p in (name or "?").split()[:2]).upper()


def profile_html(display_name: str, role: str, task: str) -> str:
    return (f'<div class="ps-profile"><div class="ps-avatar">{esc(initials(display_name))}</div>'
            f'<div><div class="ps-profile-name">{esc(display_name)}</div>'
            f'<div class="ps-profile-meta"><span class="ps-chip">{esc(role_label(role))}</span>'
            f'<span class="ps-chip ps-chip-alt">Tâche : {esc(task_label(task))}</span></div></div>'
            f'<div class="ps-profile-status">{icon("shield-check", 16)}Session vérifiée</div></div>')


def page_header(title: str, subtitle: str = "", eyebrow: str = "") -> None:
    top = f'<div class="ps-eyebrow">{esc(eyebrow)}</div>' if eyebrow else ""
    sub = f'<div class="ps-subtitle">{esc(subtitle)}</div>' if subtitle else ""
    render(f'<div class="ps-header">{top}<h1 class="ps-title">{esc(title)}</h1>{sub}</div>')


def kpi_html(label: str, value, tone: str, icon_name: str, hint: str = "") -> str:
    hint_html = f'<div class="ps-kpi-hint">{esc(hint)}</div>' if hint else ""
    return (f'<div class="ps-kpi ps-kpi-{tone}"><div class="ps-kpi-icon">{icon(icon_name, 18)}</div>'
            f'<div class="ps-kpi-label">{esc(label)}</div><div class="ps-kpi-value">{esc(value)}</div>'
            f'{hint_html}</div>')


def activity_table_html(rows: list[dict]) -> str:
    body = "".join(
        f'<tr><td class="ps-td-muted">{esc(r["date"])}</td><td>{esc(r["action"])}</td>'
        f'<td>{badge_html(r["decision"])}</td><td class="ps-td-code">{esc(r["rule"])}</td></tr>'
        for r in rows)
    return ('<div class="ps-table-wrap"><table class="ps-table"><thead><tr><th>Date</th>'
            '<th>Action</th><th>Décision</th><th>Règle</th></tr></thead>'
            f'<tbody>{body}</tbody></table></div>')


def banner_html(text: str, tone: str = "info", icon_name: str = "activity") -> str:
    return f'<div class="ps-banner ps-banner-{tone}">{icon(icon_name, 16)}<div>{text}</div></div>'


def display_name(conn, user_id: str) -> str:
    row = conn.execute("SELECT display_name FROM users WHERE user_id = ?", (user_id,)).fetchone()
    return row[0] if row and row[0] else user_id


def render(html_fragment: str) -> None:
    st.markdown(html_fragment, unsafe_allow_html=True)


CSS = """
<style>
.ps-icon{flex:none;vertical-align:-2px}
.ps-badge{display:inline-flex;align-items:center;gap:5px;padding:3px 10px 3px 8px;border-radius:999px;
  font-size:12px;font-weight:700;letter-spacing:.2px;border:1px solid transparent;white-space:nowrap}
.ps-allow{background:#ECFDF5;color:#047857;border-color:#A7F3D0}
.ps-deny{background:#FEF2F2;color:#B91C1C;border-color:#FECACA}
.ps-pending{background:#FFFBEB;color:#B45309;border-color:#FDE68A}
.ps-neutral{background:#F1F5F9;color:#334155;border-color:#E2E8F0}
.ps-decision{border-radius:12px;padding:12px 14px;margin:4px 0 8px;border:1px solid #E2E8F0;background:#fff;
  border-left-width:4px}
.ps-edge-allow{border-left-color:#10B981}.ps-edge-deny{border-left-color:#EF4444}
.ps-edge-pending{border-left-color:#F59E0B}.ps-edge-neutral{border-left-color:#94A3B8}
.ps-decision-top{display:flex;align-items:center;gap:10px;margin-bottom:5px;flex-wrap:wrap}
.ps-tool{font-weight:650;color:#0F172A;font-size:14px}
.ps-explain{color:#334155;font-size:13.5px;line-height:1.55}
.ps-card{background:#fff;border:1px solid #E2E8F0;border-radius:14px;padding:16px 18px;margin:6px 0;
  box-shadow:0 1px 2px rgba(15,23,42,.04)}
.ps-card-title{display:flex;align-items:center;gap:8px;font-weight:700;font-size:15px;color:#0F172A;margin-bottom:10px}
.ps-card-title .ps-icon{color:#4F46E5}
.ps-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px 22px}
.ps-field span{display:block;font-size:10.5px;text-transform:uppercase;letter-spacing:.7px;color:#64748B;font-weight:600}
.ps-field strong{font-size:13.5px;color:#0F172A;font-weight:600;word-break:break-all}
.ps-card-note{display:flex;align-items:center;gap:6px;font-size:11.5px;color:#64748B;margin-top:12px}
.ps-meta{font-size:12px;color:#64748B;margin:-4px 0 10px}
.ps-mail-body{white-space:pre-wrap;font-size:13.5px;color:#1E293B;background:#F8FAFC;border:1px solid #EEF2F7;
  border-radius:10px;padding:11px 13px;line-height:1.6}
.ps-alert{display:flex;gap:10px;background:#FFFBEB;border:1px solid #FDE68A;border-left:4px solid #F59E0B;
  border-radius:10px;padding:10px 13px;margin-bottom:10px;font-size:13px;color:#78350F}
.ps-alert .ps-icon{color:#D97706;margin-top:2px}
.ps-alert ul{margin:4px 0 4px 18px;padding:0}
.ps-chain{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:6px 0 4px}
.ps-arrow{width:14px;height:2px;background:#CBD5E1;border-radius:2px}
.ps-step{display:flex;align-items:center;gap:8px;background:#fff;border:1px solid #E2E8F0;border-radius:10px;padding:7px 11px}
.ps-step small{display:block;color:#64748B;font-size:11px;word-break:break-all}
.ps-step strong{font-size:12.5px;color:#0F172A}
.ps-dot{width:22px;height:22px;border-radius:50%;display:flex;align-items:center;justify-content:center;flex:none}
.ps-step-ok .ps-dot{background:#ECFDF5;color:#047857}
.ps-step-ko .ps-dot{background:#FEF2F2;color:#B91C1C}
.ps-step-wait .ps-dot{background:#FFFBEB;color:#B45309}
.ps-step-skip .ps-dot{background:#F1F5F9;color:#94A3B8}
.ps-header{margin:0 0 18px}
.ps-eyebrow{font-size:11.5px;font-weight:700;letter-spacing:1.4px;text-transform:uppercase;color:#4F46E5;margin-bottom:4px}
.ps-title{font-size:30px !important;font-weight:800 !important;letter-spacing:-.6px;color:#0F172A !important;
  margin:0 !important;padding:0 !important;line-height:1.2 !important}
.ps-subtitle{color:#64748B;font-size:14.5px;margin-top:5px}
.ps-profile{display:flex;align-items:center;gap:16px;background:#fff;border:1px solid #E2E8F0;border-radius:16px;
  padding:18px 20px;box-shadow:0 1px 2px rgba(15,23,42,.04)}
.ps-avatar{width:52px;height:52px;border-radius:14px;background:linear-gradient(135deg,#4F46E5,#7C3AED);
  color:#fff;font-weight:800;display:flex;align-items:center;justify-content:center;font-size:18px;flex:none}
.ps-profile-name{font-size:19px;font-weight:800;color:#0F172A;letter-spacing:-.3px}
.ps-profile-meta{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.ps-chip{background:#EEF2FF;color:#3730A3;border-radius:999px;padding:3px 11px;font-size:12px;font-weight:650}
.ps-chip-alt{background:#F0F9FF;color:#075985}
.ps-profile-status{margin-left:auto;display:flex;align-items:center;gap:6px;font-size:12.5px;font-weight:650;
  color:#047857;background:#ECFDF5;border:1px solid #A7F3D0;border-radius:999px;padding:5px 12px}
.ps-kpi{background:#fff;border:1px solid #E2E8F0;border-radius:16px;padding:16px 18px;position:relative;
  box-shadow:0 1px 2px rgba(15,23,42,.04);height:100%}
.ps-kpi-icon{width:36px;height:36px;border-radius:10px;display:flex;align-items:center;justify-content:center;margin-bottom:12px}
.ps-kpi-label{font-size:12.5px;color:#64748B;font-weight:600}
.ps-kpi-value{font-size:30px;font-weight:800;color:#0F172A;letter-spacing:-.8px;line-height:1.15}
.ps-kpi-hint{font-size:11.5px;color:#94A3B8;margin-top:2px}
.ps-kpi-allow .ps-kpi-icon{background:#ECFDF5;color:#047857}
.ps-kpi-deny .ps-kpi-icon{background:#FEF2F2;color:#B91C1C}
.ps-kpi-pending .ps-kpi-icon{background:#FFFBEB;color:#B45309}
.ps-kpi-brand .ps-kpi-icon{background:#EEF2FF;color:#4F46E5}
.ps-section{font-size:16px;font-weight:750;color:#0F172A;margin:26px 0 10px;letter-spacing:-.2px}
.ps-table-wrap{background:#fff;border:1px solid #E2E8F0;border-radius:14px;overflow:hidden}
.ps-table{width:100%;border-collapse:collapse;font-size:13.5px}
.ps-table th{background:#F8FAFC;color:#64748B;font-size:11px;text-transform:uppercase;letter-spacing:.7px;
  text-align:left;padding:10px 14px;border-bottom:1px solid #E2E8F0;font-weight:700}
.ps-table td{padding:10px 14px;border-bottom:1px solid #F1F5F9;color:#0F172A}
.ps-table tr:last-child td{border-bottom:none}
.ps-td-muted{color:#64748B !important;white-space:nowrap}
.ps-td-code{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#475569 !important}
.ps-banner{display:flex;gap:10px;align-items:flex-start;border-radius:12px;padding:11px 14px;font-size:13.5px;
  margin:4px 0 12px;border:1px solid}
.ps-banner .ps-icon{margin-top:2px}
.ps-banner-info{background:#EEF2FF;border-color:#C7D2FE;color:#312E81}
.ps-banner-warn{background:#FFFBEB;border-color:#FDE68A;color:#78350F}
.ps-banner-ok{background:#ECFDF5;border-color:#A7F3D0;color:#064E3B}
.ps-row{display:grid;grid-template-columns:130px 1fr;gap:10px;padding:8px 0;border-top:1px solid #F1F5F9;
  font-size:13.5px;color:#0F172A}
.ps-row:first-of-type{border-top:none}
.ps-row>span{color:#64748B;font-size:11px;text-transform:uppercase;letter-spacing:.6px;padding-top:2px;font-weight:600}
.ps-mark{background:#FEF08A;color:#713F12;padding:1px 6px;border-radius:5px;font-weight:700}
.ps-flag{display:inline-block;margin-left:6px;font-size:11.5px;color:#B45309;background:#FFFBEB;
  border:1px solid #FDE68A;border-radius:999px;padding:1px 9px;font-weight:600}
</style>
"""


def inject_css() -> None:
    render(CSS)
