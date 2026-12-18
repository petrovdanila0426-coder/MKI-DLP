"""Индекс тяжести последствий при условии раскрытия. Вероятность передачи не используется."""
DEFAULTS=dict(PHRASE=60,PAN=85,INN=45,SNILS=75,PASSWORD=90,PHONE=30,PASSPORT=85,
              BIRTH=35,PERSON=20,ADDRESS=55,ACCOUNT=70)

from finance import WEIGHTS
DEFAULTS.update(WEIGHTS)

def level(score):
    if score>=90:return 'CRITICAL'
    if score>=60:return 'HIGH'
    if score>=30:return 'MEDIUM'
    return 'LOW'

def assess(findings,status):
    if status!='INSPECTED':
        return None,None
    score=max((x['score'] for x in findings),default=0)
    return score,level(score)

def score_for(hit,weights=None):
    if hit.get('rule_id') in ('date_candidate', 'linked_partial', 'phone_incomplete', 'pan_length', 'pan_checksum'):
        return 0
    base=(weights or DEFAULTS)[hit['type']]
    if hit['type'] in WEIGHTS and hit['rule_id']=='finance_private':
        return min(100,base+10)
    return base
