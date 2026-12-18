"""Сопоставление коротких подписей и значений. Исходные фразы не попадают в отчёт."""
import re
from statistics_rules import placeholder, STOP
from extra import birth, account, OTHER_ID


NUMBERS={'PHONE','PAN','PASSPORT','INN','SNILS','ACCOUNT'}
SEP=re.compile(r'^(?P<label>[^:=\n]{2,180})\s*[:=]\s*(?P<value>\S.*)$')
LEAD=re.compile(r'(?i)^(?:вот(?:\s+(?:он[аои]?|они|это))?|держи|исправляю|правильн(?:ый|ая|ое)|уточняю|это он|верный|ниже)\s*[,.:—–-]?\s+')
BRIDGE=re.compile(r'(?i)^(?:вот(?: он[аои]?)?|секунду|секундочку|ниже|сейчас|сейчас пришлю|погоди|подожди|ой|минутку|держи|исправляю|уточняю|сейчас скину|не дописал[аи]?|ошиб(?:ся|лась)|блин не дописал сразу)[\s,.:!-]*$')
NEGATIVE=re.compile(r'(?i)\b(?:не (?:пришлю|сообщай\w*|пересылай\w*|передавай\w*|указан\w*|раскрывай\w*|нужен)|отсутствует|пример формата|забыл\w*|смените|инструкция|запрещено|запрещается)\b')
NUM=re.compile(r'\+?[0-9][0-9() .\t/-]{1,41}[0-9]')
NAME=r'[А-ЯЁ][а-яё-]{1,34}'
TYPES={
 'PHONE':'телефон','INN':'ИНН','SNILS':'СНИЛС','PAN':'номер карты',
 'BIRTH':'дата рождения','PERSON':'ФИО','ADDRESS':'адрес','ACCOUNT':'банковский счёт',
 'PASSPORT':'паспорт'}
SHAPES={
 'PHONE':'10 цифр мобильного номера или 11 цифр с 7 или 8','PAN':'13–19 цифр и проверка по алгоритму Луна',
 'INN':'10 или 12 цифр и контрольная сумма','SNILS':'11 цифр и контрольное число',
'PASSPORT':'4 цифры серии и 6 цифр номера',
 'ACCOUNT':'БИК и 20 цифр счёта с проверкой контрольной суммы'}
def lines_with_next(stream):
    it=iter(stream)
    cur=next(it,None)
    while cur is not None:
        nxt=next(it,None)
        yield cur.rstrip('\n'), (nxt or '')[:128].rstrip('\n') if not nxt or len(nxt)<128 else ''
        cur=nxt

def identify(text):
    text=text.strip(' \t.:=?!—–-')
    if not text or len(text)>180 or any(c.isdigit() for c in text) or '█' in text or '@' in text:return None
    if NEGATIVE.search(text) or OTHER_ID.search(text) and re.search(r'(?i)заказ|заявк|накладн|договор|штрихкод|артикул|id\b|документа',text):
        return 'NONE'
    if re.search(r'(?i)дата (?:встречи|договора|отч[её]та|поставки)|номер (?:заказа|билета|заявки|накладной|пропуска|обращения)',text):return 'NONE'
    for k,p in CUES.items():
        if p.search(text):return k
    return None

CUES={k:re.compile(r'\b(?:'+v+r')\s*$',re.I) for k,v in {
'PAN':'карт[аыу]|card|pan|переведи деньги','PASSPORT':'паспорт(?:а| рф)?|паспортные данные|серия и номер',
'BIRTH':'дата рождения|день рождения|родил(?:ся|ась)','INN':'инн','SNILS':'снилс|страховой номер',
'ACCOUNT':'бик|банковские реквизиты',
'PERSON':'фио|меня зовут|фамилия имя отчество','ADDRESS':'адрес(?: проживания| регистрации)?|где я живу',
'PHONE':'номер|телефон(?:а)?|мобильный|тел|моб|позвони|набери меня|перезвони мне'
}.items()}

def previous(history):
    for distance,raw in enumerate(reversed(history),1):
        if not raw:return None,0
        if BRIDGE.fullmatch(raw):continue
        return identify(raw),distance
    return None,0

def valid_num(kind,d,checks):
    if kind=='PHONE':return (len(d)==11 and d.startswith(('7','8'))) or (len(d)==10 and d.startswith('9'))
    if kind=='INN':return len(d) in (10,12) and checks[kind](d)
    if kind=='SNILS':return len(d)==11 and checks[kind](d)
    if kind=='PAN':return 13<=len(d)<=19 and checks[kind](d)
    if kind=='PASSPORT':return len(d)==10
    if kind=='ACCOUNT':return len(d)==29 and account(d)
    return False

def inspect_value(kind,value,checks,policy,entropy):
    if not value or placeholder(value) or '█' in value or value.casefold().rstrip('!.') in STOP:return None
    if kind=='ACCOUNT' and re.fullmatch(r'(?i)[0-9]{9}[ ,;]+(?:р/с|расч[её]тный сч[её]т|сч[её]т)\s*[:=№]?\s*[0-9]{20}',value):
        ok=valid_num(kind,re.sub(r'\D','',value),checks)
        return ok, SHAPES[kind] if ok else 'Пара БИК и счёта не прошла проверку.'
    if kind in NUMBERS:
        if not NUM.fullmatch(value) or re.fullmatch(r'\d{1,2}[./]\d{1,2}[./]\d{4}',value):return None
        digits=re.sub('[^0-9]','',value)
        if len(digits)<4:return None
        if valid_num(kind,digits,checks):return True,SHAPES[kind]
        return False,f'Получено цифр — {len(digits)}. Условие проверки не выполнено. Требуется {SHAPES[kind]}.'
    if kind=='BIRTH' and re.fullmatch(r'[0-9]{1,2}[./-][0-9]{1,2}(?:[./-][0-9]{1,4})?',value):
        ok=bool(re.fullmatch(r'\d{1,2}[./-]\d{1,2}[./-]\d{4}',value)) and birth(value)
        return ok,'Календарная дата проверена.' if ok else 'Дата неполная или некорректная.'
    if kind=='PERSON' and re.fullmatch(NAME+r'(?:\s+'+NAME+r'){0,2}',value):
        ok=len(value.split())==3 and value.endswith(('ич','на'))
        return ok,'Указаны фамилия, имя и отчество.' if ok else 'Недостаточно данных для полного ФИО.'
    if kind=='ADDRESS' and re.search(r'(?i)\b(?:ул\.|улица|дом\b|проспект|город|г\.|переулок|пер\.|площадь|шоссе|д\.|кв\.)',value):
        ok=bool(re.search('[0-9]',value))
        return ok,'Адрес содержит обозначение места и номер.' if ok else 'В адресе не найден номер дома.'
    return None

def probe(line,nxt,history,checks,policy,entropy):
    if not line or len(line)>360:return None
    raw=line.strip()
    if len(raw)>45 and not re.search(r'[0-9@:_=+\-]',raw):
        return None
    if not raw or '█' in raw or BRIDGE.fullmatch(raw):return None
    m=SEP.match(raw)
    if m:
        cue=m['label']
        value=m['value'].strip()
        dist=0
        kind=identify(cue)
        if not kind and BRIDGE.fullmatch(cue.strip()):kind,dist=previous(history)
    else:
        if not history or not history[-1]:return None
        value=LEAD.sub('',raw,count=1)
        if len(value)>30 and not re.search(r'[0-9@_!]|[А-ЯЁ][а-яё]+ [А-ЯЁ]',value):return None
        if not value or not re.search(r'[0-9@A-ZА-ЯЁ_!]|^[a-zа-яё]{6,}$',value):return None
        kind,dist=previous(history)
    if not kind or kind=='NONE':return None
    value=value.strip('«»"')
    if not value or len(value)>180:return None
    start=line.rfind(value)
    if start<0:return None
    extra=None
    verdict=inspect_value(kind,value,checks,policy,entropy)
    if kind in NUMBERS and NUM.fullmatch(value) and (not verdict or not verdict[0]) and re.fullmatch(r'[0-9][0-9 -]{0,20}',nxt.strip()):
        a=re.sub(r'\D','',value)
        b=re.sub(r'\D','',nxt)
        if len(a)>=2 and not valid_num(kind,b,checks) and valid_num(kind,a+b,checks):
            verdict=(True,SHAPES[kind])
            extra=(len(nxt)-len(nxt.lstrip()),len(nxt.rstrip()))
    if not verdict:return None
    ok,note=verdict
    if not ok and dist==0:
        if kind=='INN' and len(value) in (10,12):return None
    area=('Подпись и значение в одной строке' if not dist else
          'Подпись в предыдущей строке или абзаце' if dist==1 else f'Подпись выше на {dist} строки')
    if extra:area+='. Значение занимает две строки'
    return kind,start,start+len(value),ok,[area+'. Ожидается «'+TYPES[kind]+'».',note],extra
