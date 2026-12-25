import csv,json,hashlib,math
from pathlib import Path
d=Path(__file__).resolve().parent
out=d/"results"
def read(name):
    with (out/name).open(encoding="utf-8-sig") as f: return list(csv.DictReader(f))
val=read("validation.csv")
clean=sorted((float(r["score"]) for r in val if r["label"]=="0"),reverse=True)
k=math.floor(len(clean)*0.05)
threshold=clean[k]
def evaluate(rows,key):
    tn,fp,fn,tp=[sum(int(r["label"])==y and (float(r[key])>threshold)==p for r in rows) for y,p in [(0,0),(0,1),(1,0),(1,1)]]
    return dict(tn=tn,fp=fp,fn=fn,tp=tp,fpr=fp/(tn+fp),recall=tp/(tp+fn),macro_f1=tp/(2*tp+fp+fn)+tn/(2*tn+fp+fn))
result=dict(target_validation_fpr=0.05,threshold=threshold,model=hashlib.sha256((d/"model.pt").read_bytes()).hexdigest(),validation=evaluate(val,"score"),test=evaluate(read("test_predictions.csv"),"p_malicious"))
print(result)
(out/"calibration.json").write_text(json.dumps(result,indent=2),encoding="utf8")
