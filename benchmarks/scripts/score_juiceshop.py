"""Score a Juice Shop engagement's findings against challenges.yml.

Reads a findings JSON dump (from `get_findings` MCP tool or `cli.main findings
--format json`) and a copy of Juice Shop's challenges.yml. Writes raw findings
and a scored manifest to `benchmarks/results/<date>-juiceshop-authed/`.

Exit code 0 if at least 20% of the findings that were verified or refuted are verified,
exit code 2 if fewer are or if none was judged. Challenge hits are secondary and do not count.
"""

from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

from benchmarks.scoring.common import Finding, ScoredManifest, matches
from benchmarks.scoring.juiceshop import load_challenges, scoreboard_metrics

PRECISION_FLOOR = 0.20


def main(findings_json: Path, challenges_yml: Path, out_dir: Path) -> int:
    findings_raw = json.loads(findings_json.read_text())
    findings = [
        Finding(
            url=f.get("url", "") or "",
            payload=f.get("payload", "") or "",
            severity=f.get("severity", "") or "",
            finding_id=f.get("id", "") or "",
            title=f.get("title", "") or "",
            description=f.get("description", "") or "",
        )
        for f in findings_raw
    ]
    in_scope = load_challenges(challenges_yml)
    metrics = scoreboard_metrics(findings_raw, challenges_yml)
    # scoreboard_metrics gives 1.0 when nothing was verified or refuted, so also for an empty dump.
    judged = bool(metrics["verified_proofs"] or metrics["refuted"])

    catches: dict[str, str] = {}
    for gt in in_scope:
        for finding in findings:
            kind = matches(finding, gt)
            if kind:
                catches[gt.id] = kind
                break

    manifest = ScoredManifest(
        target="juiceshop",
        intensity="aggressive",
        profile="juice_shop",
        in_scope=in_scope,
        catches=catches,
        findings=findings,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(json.dumps(findings_raw, indent=2))
    (out_dir / "manifest.json").write_text(
        json.dumps(
            {
                "target": manifest.target,
                "intensity": manifest.intensity,
                "profile": manifest.profile,
                "in_scope_http": metrics["in_scope_http"],
                "will_not_chase": metrics["will_not_chase"],
                "verified_proofs": metrics["verified_proofs"],
                "candidates": metrics["candidates"],
                "refuted": metrics["refuted"],
                "precision": round(float(metrics["precision"]), 4) if judged else None,
                "challenge_hits": len(catches),
                "catches": manifest.catches,
                "missed_ids": manifest.missed_ids(),
            },
            indent=2,
        )
    )
    print(f"in_scope_http: {metrics['in_scope_http']}")
    print(f"verified_proofs: {metrics['verified_proofs']}")
    print(f"precision: {format(float(metrics['precision']), '.2%') if judged else 'not measured, no finding was verified or refuted'}")
    print(f"will_not_chase: {metrics['will_not_chase']}")
    print(f"candidates: {metrics['candidates']}")
    print(f"challenge_hits: {len(catches)}/{metrics['in_scope_http']} (secondary; not 17/116)")
    print("scoreboard: in-scope HTTP / verified proofs / precision")
    return 0 if judged and float(metrics["precision"]) >= PRECISION_FLOOR else 2


if __name__ == "__main__":
    today = date.today().isoformat()
    sys.exit(
        main(
            Path(sys.argv[1]),
            Path(sys.argv[2]),
            Path(f"benchmarks/results/{today}-juiceshop-authed"),
        )
    )
