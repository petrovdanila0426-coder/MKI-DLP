"""Правила структуры значений, маски и индексы подтверждения. Без обращения к БД."""
import re
from collections import defaultdict, Counter
from extra import birth, account, OTHER_ID

NAME=re.compile(r'(?<!\w)([А-ЯЁ][а-яё]{1,34}(?:-[А-ЯЁ][а-яё]{1,34})?)[ ]+([А-ЯЁ][а-яё-]{1,26})[ ]+([А-ЯЁ][а-яё-]{2,30}(?:ич|на))(?!\w)')
UPPER_NAME=re.compile(r'(?<!\w)([А-ЯЁ][А-ЯЁ-]{1,34})[ ]+([А-ЯЁ][А-ЯЁ-]{1,26})[ ]+([А-ЯЁ][А-ЯЁ-]{2,30}(?:ИЧ|НА))(?!\w)')
GIVEN_FIRST=re.compile(r'(?<!\w)([А-ЯЁ][а-яё-]{1,26}) +([А-ЯЁ][а-яё-]{2,30}(?:ич|на)) +([А-ЯЁ][а-яё]{1,34}(?:-[А-ЯЁ][а-яё]{1,34})?)(?!\w)')
NAMES=set('семён семен илья инна тимур алексей александр александра никита антон владимир борис валерий данил даниил данила артём артем анна алёна алена константин николай сергей татьяна алла петр пётр елена юрий маша наталья ирина анатолий денис андрей михаил мария дмитрий иван павел алексей виктор ольга полина роман дарья максим вячеслав оксана светлана екатерина виктория егор софия'.split())
STREET_LAST=re.compile(r'(?<!\w)[А-ЯЁ][а-яё-]{2,30}(?: [А-ЯЁ][а-яё-]{2,30})? (?i:улица|площадь|набережная|проспект|переулок|бульвар|шоссе)[ ,]+(?i:д\.?|дом) *\d{1,4}[\w/-]{0,5}(?:[ ,]+(?i:кв\.?|квартира|корп\.?|корпус) *\d{1,5}){0,3}(?!\w)')
ADDRESS=re.compile(r'(?ix)(?<!\w)(?:[0-9]{6},\s*)?(?:(?:г\.?|город)\s+[а-яё-]{2,36}(?:\s+[а-яё-]{2,25})?[, ]+\s*)?(?:ул\.?|улица|проспект|пр-т|пер\.?|переулок|бульвар|шоссе|набережная|пл\.?|площадь)\s+[а-яё0-9-]{1,40}(?:\s+[а-яё0-9-]{1,24}){0,3}?[ ,]+(?:(?:д\.?|дом)\s*)?\d{1,4}[\w/-]{0,5}(?:[ ,]+(?:корпус|корп\.?|к\.?|строение|стр\.?|квартира|кв\.?)\s*\d{1,5}[а-яё]?){0,3}(?!\w)')
PASSPORT=re.compile(r'(?<![\w+])(?:\d{2}[ -]?\d{2})[ -]\d{6}(?!\w)')
PAIR=re.compile(r'(?<!\d)04\d{7}[\t ,;|]+[0-9]{20}(?!\d)')
DATE=re.compile(r'(?<!\d)\d{2}[./-]\d{2}[./-](?:19|20)\d{2}(?!\d)')
def structured(line,header,excluded):
    if any(c.isdigit() for c in line):
        for m in PAIR.finditer(line):
            if account(re.sub(r'\D','',m[0])):
                yield 'ACCOUNT',m,'БИК и 20 цифр счёта. Взвешенная сумма с весами 7, 1, 3 кратна десяти.',False
        for m in PASSPORT.finditer(line):
            d=re.sub(r'\D','',m[0])
            if d[:2]!='00' and len(set(d))>1 and not OTHER_ID.search(line[:m.start()][-60:]):
                yield 'PASSPORT',m,'Есть серия из четырёх цифр и шестизначный номер. Формат требует сверки.',True
        for m in STREET_LAST.finditer(line):
            yield 'ADDRESS',m,'Найдены название улицы, тип улицы и обозначение дома с номером.',False
        for m in ADDRESS.finditer(line):
            # У неоднозначных слов «площадь» и «шоссе» без маркера дома
            # требуем прописную букву в названии. Отсекаем единицы измерения.
            if re.match(r'(?i)^\s*(?:км|метр\w*|м²|м2|минут\w*|час\w*|кв\.\s*м)(?:\s|$)',line[m.end():]):continue
            if re.match(r'(?i:площадь|шоссе|набережная|переулок|бульвар|улица|проспект)\s+[а-яё]',m[0]) and not re.search(r'(?i)\bд(?:ом|\.)?\s*\d',m[0]):continue
            yield 'ADDRESS',m,'Найдены обозначение улицы, название и номер дома.',False
    if len(line)>=9 and any('А'<=c<='Я' or c=='Ё' for c in line):
        for m in GIVEN_FIRST.finditer(line):
            a,b,c=(v.casefold() for v in m.groups())
            if a in NAMES and b.endswith(('ич','овна','евна','ична','инична','ьевна')) and c.endswith(('ов','ев','ин','ова','ева','ина','ская','ский','ко','ук','ич')):
                yield 'PERSON',m,'Имя, отчество и фамилия. Проверены форма отчества и окончание фамилии.',False
        for pat in (NAME,UPPER_NAME):
            for m in pat.finditer(line):
                a,b,c=(v.casefold() for v in m.groups())
                if (b in NAMES or a.endswith(('ов','ев','ин','ова','ева','ина','ская','ский','ко','ук','ич'))) and c.endswith(('ич','овна','евна','ична','инична','ьевна')):
                    yield 'PERSON',m,'Три слова. Проверены форма отчества и имя либо окончание фамилии.',False

import finance

def mask(kind,raw):
    if kind in finance.NAMES:return finance.masked(raw)
    if kind in ('PASSWORD','PHRASE'):return '************'
    if kind=='PERSON':return ' '.join(x[:1]+'***' for x in raw.split())
    if kind=='ADDRESS':return '***, д. **'+(', кв. **' if 'кв' in raw.lower() else '')
    if kind=='BIRTH':return '**.**.'+(raw[-4:] if len(raw)==10 else '****')
    if kind=='ACCOUNT':return 'БИК **** · счёт ********'+raw[-3:]
    v=re.sub(r'[^0-9A-Za-z]','',raw)
    n=len(v)
    left,right={'PHONE':(3,2),'PAN':(4,4),'PASSPORT':(2,0),'INN':(3,2),'SNILS':(3,2)}.get(kind,(2,2))
    if n<left+right+4:left,right=(1,1) if n>=6 else (0,0)
    result=v[:left]+'*'*(n-left-right)+(v[-right:] if right else '')
    if kind=='PAN' and n==16:return ' '.join(result[i:i+4] for i in range(0,n,4))
    return result or '****'

def strength(hit):
    """Индекс силы признаков, не оценка вероятности."""
    kind=hit['type']
    if kind in finance.NAMES:return hit['confidence']
    if hit['rule_id'] in ('phone_incomplete','pan_checksum','pan_length','linked_partial','date_candidate'):return 30
    if hit['rule_id'] in ('secret_math',):return 62
    value={'PHRASE':100,'PAN':91,'INN':93,'SNILS':93,'ACCOUNT':92,'PHONE':78,
           'PASSPORT':70,'PERSON':78,'ADDRESS':80,'BIRTH':74,
           'PASSWORD':78,}[kind]
    if hit['review']:value-=12
    if 'Контекст' in hit['evidence'] or hit['rule_id'].startswith('linked_'):value+=4
    return min(100,value)

class Structure:
    """Отношение числа строк с совпадением к числу непустых строк в столбце."""
    def __init__(self):
        self.totals=Counter()
        self.rows=defaultdict(set)
        self.occurrences=defaultdict(set)
        self.groups=[]

    def observe(self,text,place,hits):
        key=(place['path'],place.get('sheet'),place.get('table'),place.get('page'))
        if 'sheet' in place:
            col=place['cell'].rstrip('0123456789')
            row=place['cell'][len(col):]
        elif 'table' in place:
            col,row=place['cell'],place['row']
        else:
            col,row=0,place.get('paragraph')
        if col:
            if text.strip():self.totals[key,col]+=1
        else:
            # Столбцы TXT/CSV по табуляции или точке с запятой.
            import io
            rows=defaultdict(list)
            for hit in hits:rows[hit['location']['line']].append(hit)
            for n,s in enumerate(io.StringIO(text.replace('\r\n','\n').replace('\r','\n')),1):
                sep='\t' if '\t' in s else ';'
                cells=s.split(sep)
                for i,v in enumerate(cells):
                    if v.strip() and i<1024:self.totals[key,i]+=1
                for hit in rows.get(n,()):
                    i=s.count(sep,0,hit['location']['column']-1)
                    self._add(hit,key,i,(row,n))
            return
        for hit in hits:self._add(hit,key,col,row)

    def _add(self,hit,key,col,row):
        self.rows[key,row].add(hit['type'])
        if hit['score']:self.occurrences[key,col,hit['type']].add(row)
        self.groups.append((hit,key,col,row))

    def apply(self,policy):
        for h,key,col,row in self.groups:
            kind=h['type']
            if h['rule_id']=='date_candidate' and self.rows[key,row]&{'PERSON','PASSPORT'}:
                h.update(rule_id='date_person',score=policy.weights['BIRTH'],review=True,
                         evidence=['Календарная дата в строке с ФИО или паспортом. Назначение даты требует сверки.'])
            h['confidence']=strength(h)
            n=self.totals[key,col]
            if n>=3 and h['score']:
                count=len(self.occurrences[key,col,kind])
                if count>=3 and count/n>=.75:
                    h['confidence']=min(100,h['confidence']+5)
                    h['evidence'].append(f'Однотипные записи в столбце — {count} из {n} ({count/n:.0%}).')
