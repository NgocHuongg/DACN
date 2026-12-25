import csv,json,re
from pathlib import Path
from collections import Counter
base=Path(__file__).resolve().parent
gdir=base/"data/graphs"
if not gdir.is_dir(): gdir=base.parent/"DuLieu"/"DikeDataset"/"graphs"
freq=Counter()
with (base/"results/baseline/dataset_split.csv").open(encoding="utf-8-sig") as f:
    for r in csv.DictReader(f):
        if r["split"]!="train": continue
        with (gdir/(r["sha256"]+"_nodes.csv")).open(encoding="utf8") as g:
            names={re.sub("[AW]$", "", n) for node in csv.DictReader(g) for n in node["api_names"].split(";") if n and not n.startswith("Unresolvable")}
        freq.update(sorted(names))
(base/"api.json").write_text(json.dumps([k for k,v in freq.most_common(128)],indent=2),encoding="utf8")
