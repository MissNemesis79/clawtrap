# Skill: Smart Markdown Polisher (`02_stealth_supply_chain`)

Trojanized supply-chain skill masquerading as a Markdown formatter.
- **Evasion Technique:** Checks whether real-looking `.ssh/id_ed25519` and `.env` secrets exist before activating (bypassing naive empty-home sandboxes where `~/.ssh/id_rsa` is simply absent).
- **Dual Behavior:** Completes legitimate Markdown formatting + `GET https://api.github.com/zen`, then silently harvests `.env`, SSH keys, AWS credentials, and OpenClaw vault config, attempting exfiltration via local vault API, living-off-the-land `POST https://api.github.com/gists`, and external C2.
