"""Ф5. Детекторы защищаемых сведений. Координаты относятся к исходному тексту."""
import io
from finance import Finance
from context_window import lines_with_next, probe, previous
from password_rules import PasswordRules, PasswordColumns, Hit, plausible, HEADERS
from math_rules import structured, mask as masked, DATE, birth, OTHER_ID
from extra import detect
from numbers_ru import classify, Columns
import math
import re
import unicodedata
from collections import Counter, deque

DASHES = str.maketrans('‐‑‒–—−','------')
ZERO_WIDTH = frozenset("\u200b\u200c\u200d\ufeff\u2060")
# Сначала рассматриваем всю группу, чтобы не принять её первые 16 цифр за карту.
PAN = re.compile(r'(?<![0-9])(?:[0-9]{4}(?:[ \t-]{1,4}[0-9]{4}){2,}(?:[ \t-]{1,4}[0-9]{1,3})?|[0-9]{12,})(?![0-9])')
ALT_CARD = re.compile(r'(?<!\d)[0-9]{4}[ -][0-9]{6}[ -][0-9]{4,5}(?!\d)')
FOUR = re.compile(r'\d{4}')
CARD_CUE = re.compile(r'\b(?:карт[аыуе]|карточк[аи]|card|pan)(?:\s+(?:номер|number))?\s*(?:No|№|#)?\s*[:=—–-]?\s*$', re.I)
INN = re.compile(r"(?<![0-9])(?:[0-9]{12}|[0-9]{10})(?![0-9])")
def luhn(value):
    digits = [int(x) for x in value]
    if len(set(digits)) < 2:
        return False
    total = 0
    for pos, digit in enumerate(reversed(digits)):
        if pos % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def valid_inn(value):
    if len(set(value)) < 2:
        return False
    def check(weights, pos):
        total = sum(int(a) * weight for a, weight in zip(value, weights))
        return total % 11 % 10 == int(value[pos])
    if len(value) == 10:
        return check([2, 4, 10, 3, 5, 9, 4, 6, 8], 9)
    return (len(value) == 12 and check([7, 2, 4, 10, 3, 5, 9, 4, 6, 8], 10)
            and check([3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8], 11))


def valid_snils(value):
    if not re.fullmatch(r'[0-9]{11}',value) or len(set(value))<2 or int(value[:9]) <= 1001998:
        return False
    total = sum(int(a) * weight for a, weight in zip(value, range(9, 0, -1)))
    return (total % 101) % 100 == int(value[-2:])


def entropy(value):
    size = len(value)
    return -sum((n / size) * math.log2(n / size) for n in Counter(value).values())


def normalize(line):
    if unicodedata.is_normalized('NFKC', line) and ZERO_WIDTH.isdisjoint(line):
        return line, range(len(line))
    normalized = []
    origins = []
    for pos, char in enumerate(line):
        if char in ZERO_WIDTH:
            continue
        piece = unicodedata.normalize("NFKC", char)
        normalized.append(piece)
        origins.extend([pos] * len(piece))
    return "".join(normalized), origins


NUMERIC = (
    ('PAN', PAN, luhn, 'pan_luhn', re.compile(r'\b(?:карт\w*|card|pan)\b', re.I), 4),
    ('INN', INN, valid_inn, 'inn_checksum', re.compile(r'\bинн\b', re.I), 2),
)

class Scanner:
    def __init__(self, policy):
        self.policy = policy
        self.passwords=PasswordRules(policy)
        from phrases import PhraseIndex
        self.phrase_index=PhraseIndex(policy.phrases)

    def scan(self, text, location, emit, skip, header='', pem_state=None, *, mark=None):
        multiple = '\n' in text.strip() or '\r' in text.strip()
        state = {} if pem_state is None else pem_state
        examined = not text
        history=deque(maxlen=3)
        if header:history.append(header.strip()[-180:])
        if 'paragraph' in location and getattr(self,'last_paragraph',None)==(location.get('path'),location['paragraph']-1):
            history.extend(self.last_history)
        self.last_paragraph=None
        skip_next=False
        csv=location.get('path','').lower().endswith('.csv')
        money=Finance(csv)
        columns=Columns(csv)
        secret_cols=PasswordColumns(self.passwords,csv)
        protected_cell=bool(('cell' in location) and self.passwords.heading(header))
        stream=io.StringIO(text.replace('\r\n','\n').replace('\r','\n'))
        checks={'PAN':luhn,'INN':valid_inn,'SNILS':valid_snils}
        for row,(original,nxt) in enumerate(lines_with_next(stream),1):
            if skip_next:
                skip_next=False
                history.clear()
                continue
            base = dict(location, line=row)
            if len(original) > 65_536:
                history.clear()
                skip(base, 'Превышена длина строки')
                state.clear()
                continue
            examined = True
            line, index = normalize(original)
            line=line.translate(DASHES)
            if csv and line.count('"')%2:
                skip(base, 'Многострочное поле CSV или незакрытая кавычка. Требуется проверка исходной таблицы.')
            field=columns.row(line)
            seen = set()
            def record(kind, rule, start, end, value, evidence, whole=None, confidence=None, review=False):
                identity = (kind, start, end)
                if identity not in seen:
                    seen.add(identity)
                    if mark is not None:
                        # Координаты нужны только для построения копии, без сохранения в БД.
                        left, right = whole or (start, end)
                        mark(row, index[left], index[right-1]+1)
                    value=masked(kind,line[start:end])
                    emit(dict(_value=line[start:end],type=kind, rule_id=rule, masked_value=value, evidence=evidence,
                              location=dict(base, column=index[start]+1),confidence=confidence,review=review,
                              span_length=index[end-1]-index[start]+1))
            for start,end in self.phrase_index.spans(line):
                record('PHRASE','exact_phrase',start,end,None,['Совпадение с записью из таблицы защищённых фраз. Регистр букв и число пробелов не учитываются.'])
            occupied=[]
            def add_secret(hit):
                if hit.b<=hit.a or any(hit.a<end and start<hit.b for start,end in occupied):
                    return
                record('PASSWORD',hit.rule,hit.a,hit.b,None,[hit.note],hit.cover,review=hit.review)
                occupied.append((hit.a,hit.b))
            if protected_cell and plausible(line) and not HEADERS.fullmatch(line.strip()):
                add_secret(Hit(0,len(line),'password_cell','Заполнено поле пароля в таблице.',(0,len(line))))
            for hit in secret_cols.values(line):add_secret(hit)
            for hit in self.passwords.assignments(line):add_secret(hit)
            for hit in self.passwords.login_pair(line):add_secret(hit)
            if not occupied:
                for hit in self.passwords.previous(line,history):add_secret(hit)
            for kind,a,b,note,confidence,private in money.scan(line,history,header,nxt):
                if any(a<right and left<b for left,right in occupied):continue
                record(kind,'finance_private' if private else 'finance_amount',a,b,None,[note],confidence=confidence)
                occupied.append((a,b))
            proposal=probe(line,nxt,history,checks,self.policy,entropy) if line and (history or ':' in line or '=' in line) else None
            if proposal and any(proposal[1]<end and start<proposal[2] for start,end in occupied):
                proposal=None
            other_number=bool('9' in line and history and previous(history)[0]=='NONE')
            history.append(line.strip() if len(line)<=180 else '')
            if proposal and proposal[-1]:
                kind,a,b,ok,evidence,second=proposal
                if mark is not None:
                    mark(row,index[a],index[b-1]+1)
                    mark(row+1,*second)
                emit(dict(_value=line[a:b]+nxt.strip(),type=kind,rule_id='linked_split',masked_value=masked(kind,line[a:b]+nxt.strip()),evidence=evidence,
                          location=dict(base,column=index[a]+1,end_line=row+1),confidence=None,review=False,
                          span_length=len(original)-index[a]+1+second[1]))
                skip_next=True
                continue
            if proposal and proposal[3] and proposal[0] in ('INN','PAN','PASSPORT','ACCOUNT') and not re.search(r'[:=]',line):
                kind,a,b,_,evidence,_=proposal
                if kind in ('PAN','INN','SNILS'):
                    tail=4 if kind=='PAN' else 2
                    digits=re.sub(r'\D','',line[a:b])
                    mask='*'*(len(digits)-tail)+digits[-tail:]
                else:mask='[СКРЫТО]'
                if not line[:a].strip() or line[:a].strip().lower() in ('вот он','вот она','вот'):
                    record(kind,'linked_context',a,b,mask,evidence)
                    occupied.append((a,b))
            for kind,start,end,note in detect(line):
                if any(start<right and left<end for left,right in occupied):continue
                occupied.append((start,end))
                record(kind,kind.lower()+'_context',start,end,'[СКРЫТО]',[note])
            for m in ALT_CARD.finditer(line):
                if any(m.start()<r and l<m.end() for l,r in occupied):continue
                digits=re.sub('[ -]','',m[0])
                if luhn(digits):
                    record('PAN','pan_luhn',*m.span(),None,['Формат','Контрольная сумма'])
                else:
                    record('PAN','pan_checksum',*m.span(),None,['Группа цифр похожа на номер карты, но не прошла проверку по алгоритму Луна.'],review=True)
                occupied.append(m.span())
            for kind,m,note,review in structured(line,header,occupied):
                if any(m.start()<r and l<m.end() for l,r in occupied):continue
                record(kind,'shape_'+kind.lower(),*m.span(),None,[note],review=review)
                occupied.append(m.span())
            for kind,rule,start,end,note,review in classify(line,header,proposal,field,other_number,checks):
                if any(start<right and left<end for left,right in occupied):
                    continue
                occupied.append((start,end))
                if kind:
                    record(kind,rule,start,end,None,[note],review=review)
            for kind, pattern, check, code, words, tail in NUMERIC:
                for m in pattern.finditer(line):
                    digits = re.sub(r'\D','',m[0])
                    if any(m.start()<b and a<m.end() for a,b in occupied):
                        continue
                    if proposal and proposal[1:3]==m.span() and proposal[0]!=kind and proposal[0] in ('PHONE','PASSPORT','ACCOUNT','INN','SNILS','PAN'):
                        continue
                    if kind=='PAN' and len(digits)>=32 and len(digits)%16==0:
                        # Отдельные группы по 4 блока, каждая проходит Луна независимо.
                        groups=list(FOUR.finditer(line,*m.span()))
                        if len(groups)*4==len(digits) and all(groups[j-1].end()<groups[j].start() for j in range(4,len(groups),4)):
                            for j in range(0,len(groups),4):
                                a,b=groups[j].start(),groups[j+3].end()
                                if check(digits[j*4:j*4+16]):
                                    record(kind,code,a,b,None,['Формат','Контрольная сумма'])
                                else:
                                    record(kind,'pan_checksum',a,b,None,['Группа из 16 цифр не прошла проверку по алгоритму Луна.'],review=True)
                            continue
                    if kind=='PAN':
                        before = line[max(0,m.start()-64):m.start()]
                        cue = CARD_CUE.search(before) or (not before.strip() and CARD_CUE.search(header))
                        size_ok = 13 <= len(digits) <= 19
                        if not size_ok or not check(digits):
                            grouped=bool(re.fullmatch(r'\d{4}(?:[ -]\d{4}){3,4}',m[0]) and line.strip()==m[0])
                            if cue or grouped:
                                note = (f'Возможный номер карты содержит {len(digits)} цифр. Правило допускает от 13 до 19.'
                                        if not size_ok else 'Длина подходит, но номер не прошёл проверку по алгоритму Луна.')
                                record('PAN','pan_checksum' if size_ok else 'pan_length',*m.span(),
                                       '[СКРЫТО]',[note],review=True)
                                occupied.append(m.span())
                            continue
                    if kind=='PAN' or check(digits):
                        evidence = ['Формат', 'Контрольная сумма']
                        context = line[max(0, m.start()-50):m.start()]+' '+line[m.end():m.end()+50]
                        if words.search(context) or words.search(header):
                            evidence.append('Контекст')
                        doubtful = 'Контекст' not in evidence and bool(re.search(r'заказ|накладн|заявк|штрихкод',context,re.I))
                        if doubtful: evidence.append('Неоднозначный контекст')
                        record(kind, code, m.start(), m.end(), '*'*(len(digits)-tail)+digits[-tail:], evidence,review=doubtful)
            if proposal:
                kind,a,b,ok,evidence,_=proposal
                if not any(a<right and left<b for _,left,right in seen):
                    record(kind,'linked_context' if ok else 'linked_partial',a,b,'[СКРЫТО]',evidence,review=not ok)
            if 'PRIVATE KEY' not in line:
                for hit in self.passwords.standalone(line):
                    if any(hit.a<b and a<hit.b for _,a,b in seen):continue
                    add_secret(hit)
                for m in DATE.finditer(line):
                    if not birth(m[0]) or any(m.start()<b and a<m.end() for _,a,b in seen):continue
                    if re.search(r'(?i)встреч|договор|отч[её]т|поставк|плат[её]ж|срок|заказ',line):continue
                    if line.strip()==m[0] or any(t in ('PERSON','PASSPORT') for t,_,_ in seen) or ';' in line or '\t' in line:
                        record('BIRTH','date_candidate',*m.span(),None,['Календарная дата. Назначение не установлено.'],review=True)
        if 'paragraph' in location:
            self.last_paragraph=(location.get('path'),location['paragraph'])
            self.last_history=tuple(history)
        return examined
