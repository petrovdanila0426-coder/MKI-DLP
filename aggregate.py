"""Совместное расположение полей, сходство строк и масштаб раскрытия."""
from collections import Counter, defaultdict
from math import log10, prod
import re
from policy import TYPES

def normalized(t,s):
    if t in {'PHONE','PAN','INN','SNILS','PASSPORT','ACCOUNT'}:
        n=re.sub(r'\D','',s)
        return n[-10:] if t=='PHONE' else n
    return ' '.join(s.casefold().split())

def jaccard(shapes):
    frequencies=Counter(shapes)
    n=sum(frequencies.values())
    if n<2:return 0
    pairs=list(frequencies.items())
    total=sum(k*(k-1)/2 for k in frequencies.values())
    for i,(a,k) in enumerate(pairs):
        for b,m in pairs[:i]:
            total+=k*m*len(a&b)/len(a|b)
    return 2*total/(n*(n-1))

def combine(structure,score):
    if score is None:return None,[]
    records=defaultdict(lambda:defaultdict(dict))
    distinct=defaultdict(set)
    notes=[]
    for h,key,col,row in structure.groups:
        if not h['score'] or h['type']=='PASSWORD':continue
        t=h['type']
        v=normalized(t,h.get('_value',''))
        if not v:continue
        distinct[t].add(v)
        rec=records[key][row]
        rec[t,v]=h['score']
    for key,rows in records.items():
        shapes=[]
        signatures=set()
        maximum=0
        for record in rows.values():
            weights={k:v for (k,_),v in record.items()}
            if len(weights)<2 or not weights.keys()&{'PERSON','PHONE','PASSPORT','SNILS','INN'}:continue
            base=round(100*(1-prod(1-s/100 for s in weights.values())))
            if 'PAY' in weights and weights.keys() & {'PERSON','PASSPORT','SNILS','INN'}:
                # Идентифицируемая выплата защищается независимо от числа строк.
                base=max(60,base)
            score=max(score,base)
            maximum=max(maximum,base)
            if len(weights)>=3:
                shapes.append(frozenset(weights))
                signatures.add(frozenset(record))
        if maximum:
            notes.append(f'Связанные поля в одной строке. Максимальная тяжесть сочетания — {maximum} из 100.')
        n=len(signatures)
        if n>=5 and len(shapes)/len(rows)>=.6:
            j=jaccard(shapes)
            if j>=.7:
                score=max(score,60,min(100,round(maximum+15*log10(n))))
                notes.append(f'Возможная клиентская база. Разных записей — {n}, сходство наборов полей по Жаккару — {j:.0%}.')
    for t,values in distinct.items():
        n=len(values)
        if n>=5:
            b=max(h['score'] for h,*_ in structure.groups if h['type']==t)
            score=max(score,min(100,round(b+15*log10(n))),60 if n>=50 else 0)
            notes.append(f'{TYPES[t]} · различных значений — {n}. Учтён масштаб раскрытия.')
    return score,notes
