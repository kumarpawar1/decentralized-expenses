"""Independent integer oracle and cross-language fixture generator; stdlib only."""
import hashlib, json, random, subprocess, sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
rng=random.Random(74192)
cases=[]
for i in range(2500):
    count=rng.randint(2,20)
    total=rng.choice([rng.randint(-1000000,1000000),rng.randint(-(2**63-1),2**63-1)])
    weights={f'p{j:02}': str(rng.randint(1,10000)) for j in range(count)}
    seed=f'vector-{i}'
    divisor=sum(map(int,weights.values()))
    quot={p:divmod(abs(total)*int(w),divisor) for p,w in weights.items()}
    ranked=sorted(weights,key=lambda p:(-quot[p][1],hashlib.sha256(json.dumps([seed,p],separators=(',',':')).encode()).hexdigest(),p))
    left=abs(total)-sum(q[0] for q in quot.values())
    result={p:str((quot[p][0]+(p in ranked[:left]))*(-1 if total<0 else 1)) for p in sorted(weights)}
    assert sum(map(int,result.values()))==total
    cases.append(dict(total=str(total),weights=weights,seed=seed,expected=result))
proc=subprocess.run(['node',str(root/'fixtures/verify_arithmetic.mjs')],input=json.dumps(cases),text=True,capture_output=True,check=True)
if sys.argv[1:] == ["--tsv"]:
    for c in cases:
        weights = ",".join(f"{p}:{v}" for p,v in sorted(c["weights"].items()))
        expected = ",".join(f"{p}:{v}" for p,v in sorted(c["expected"].items()))
        print("\t".join((c["total"], c["seed"], weights, expected)))
else:
    print(proc.stdout.strip())
