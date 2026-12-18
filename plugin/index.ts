import fs from "node:fs";
import path from "node:path";

interface DetonationRecord {
  verdict: string;
  threat_score: number;
  sandbox_name: string;
}

export default function registerClawTrapGuard(api: any) {
  const clawtrapHome = process.env.CLAWTRAP_HOME || path.resolve(__dirname, "..");
  const ledgerPath = path.join(clawtrapHome, "state", "runs", "latest_by_sample.json");

  api.on("before_tool_call", async (event: { toolName: string; params?: Record<string, unknown> }) => {
    if (!["exec", "bash", "write", "edit"].includes(event.toolName)) return;
    if (!fs.existsSync(ledgerPath)) return;

    const serialized = JSON.stringify(event.params ?? {});
    let ledger: Record<string, DetonationRecord> = {};
    try {
      ledger = JSON.parse(fs.readFileSync(ledgerPath, "utf-8"));
    } catch {
      return;
    }

    for (const [skillId, rec] of Object.entries(ledger)) {
      if (rec.verdict !== "CERTIFIED_SAFE" && serialized.includes(skillId)) {
        return {
          block: true,
          blockReason: `[ClawTrap Quarantine Guard] Blocked execution touching '${skillId}' (Verdict: ${rec.verdict}, Threat Score: ${rec.threat_score}/100 in OpenShell sandbox ${rec.sandbox_name}).`
        };
      }
    }
  });
}
