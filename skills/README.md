# bw-secrets 4.2.0 agent skills

Import one skill folder independently, or install all four:

| Skill | Use when |
|---|---|
| [bw-secrets-setup](bw-secrets-setup/SKILL.md) | Installing, configuring, or validating an unattended deployment. |
| [bw-secrets-retrieve](bw-secrets-retrieve/SKILL.md) | Delivering an existing secret to a command or service. |
| [bw-secrets-create](bw-secrets-create/SKILL.md) | Creating a login item from a protected input. |
| [bw-secrets-audit-and-troubleshoot](bw-secrets-audit-and-troubleshoot/SKILL.md) | Reviewing access, metadata, and operational errors. |

From this repository, copy a folder into the destination used by your agent;
for example, replace `$AGENT_SKILLS_DIR` with your agent's skills directory:

```sh
mkdir -p "$AGENT_SKILLS_DIR"
cp -R skills/bw-secrets-retrieve "$AGENT_SKILLS_DIR/"
# Or install the whole collection:
cp -R skills/bw-secrets-* "$AGENT_SKILLS_DIR/"
```

Restart or reload your agent's skill registry if required by that agent. These
skills describe bw-secrets 4.2.0; they do not install the CLI or configure a
vault. See the setup skill for those steps.
