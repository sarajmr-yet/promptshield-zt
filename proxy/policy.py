"""
Chargement et validation de la politique YAML.

Une politique invalide lève une erreur au démarrage : le proxy ne doit jamais tourner
avec une politique absente ou mal écrite (sécurité par défaut).
"""
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from proxy.tools import MODIFIABLE_FIELDS, TOOL_SPECS

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_PATH = ROOT / "config" / "policy.yaml"

Scope = Literal["own_record", "assigned_clients", "all", "own_mailbox"]
Role = Literal["invite", "client", "conseiller", "administrateur"]


class ToolRule(BaseModel):
    model_config = ConfigDict(extra="forbid")   # une clé inconnue = faute de frappe = erreur
    scope: Scope
    max_calls_per_session: int | None = Field(default=None, ge=1)
    require_human_approval: bool = False
    allowed_fields: list[str] | None = None


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int
    default: Literal["deny"]                     # seule valeur acceptée
    external_content_mode: Literal["provenance", "read_only"]
    sensitive_tools: list[str]
    roles: dict[Role, dict[str, ToolRule]]
    tasks: dict[str, list[str]]

    @model_validator(mode="after")
    def check_tools_exist(self):
        known = set(TOOL_SPECS)
        for role, rules in self.roles.items():
            for tool, rule in rules.items():
                if tool not in known:
                    raise ValueError(f"Rôle {role} : outil inconnu {tool}")
                if rule.allowed_fields and not set(rule.allowed_fields) <= MODIFIABLE_FIELDS:
                    raise ValueError(f"Rôle {role} : champ non modifiable dans allowed_fields")
        for task, tools in self.tasks.items():
            if not set(tools) <= known:
                raise ValueError(f"Tâche {task} : outil inconnu")
        if not set(self.sensitive_tools) <= known:
            raise ValueError("sensitive_tools : outil inconnu")
        return self


def load_policy(path: Path | str = DEFAULT_POLICY_PATH) -> Policy:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return Policy.model_validate(data)
