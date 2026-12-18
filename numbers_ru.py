"""Разрешение конфликтов телефон / СНИЛС / ИНН до начисления баллов.

Используются участки исходной строки. Нельзя удалять все разделители
из строки целиком, иначе склеиваются соседние реквизиты.
"""
from bisect import bisect_right
import re
from extra import OTHER_ID

# Пробелы здесь не включают табуляцию (границу полей).
SEP = r'[ .-]{0,2}'
END = SEP + '(?:' + '|'.join(
    SEP.join('[0-9]{'+str(size)+'}' for size in groups)
    for groups in ((3,2,2),(2,2,3),(2,3,2),(4,3))
) + ')'
AREA = r'(?:\([ ]?[0-9]{3}[ ]?\)|[0-9]{3})'
MOBILE = r'(?:\([ ]?9[0-9]{2}[ ]?\)|9[0-9]{2})'
CANDIDATE = re.compile(
    r'(?<![\w+])(?:'
    r'(?P<grouped>[0-9]{3}[- ][0-9]{3}[- ][0-9]{3}[- ][0-9]{2})|'
    r'(?P<full>(?:\+[ ]?7|[78])'+SEP+AREA+END+r')|'
    r'(?P<short>'+MOBILE+END+r')|'
    r'(?P<plain>[0-9]{11}))(?!\w)')
PART = re.compile(r'(?<![\w+])(?:[78]|\+7)[0-9]{6,9}(?!\w|[ -][0-9])')
LABELS = (
    ('SNILS', r'снилс(?:[а]|\s+сотрудника)?|snils|страховой номер(?: индивидуального лицевого сч[её]та)?'),
    ('INN', r'инн|inn'),
    ('PHONE', r'телефон(?:а|ы|ный номер)?|тел|моб|сот|мобильн(?:ый|ого|ая)|контактный номер|мой номер|номер телефона|позвоните|звони|phone|mobile|tel|phone number|mobile phone'),
    ('OTHER', r'номер (?:заказа|билета|заявки|пропуска|обращения|договора)|заказ|заявка|артикул|id|order|invoice|штрихкод'),
)
SIGNS = [(name,re.compile(r'(?<!\w)(?:'+expr+r')(?:[. ]+(?:контактный|мобильный|для связи|клиента|сотрудника|абонента|рабочий|домашний|рф|моб|тел|номер))?[. \t]*(?:№|no|#)?[ :=–—\-«"‘“]*$',re.I))
         for name,expr in LABELS]

def label(text):
    text = text.strip().strip("\"'«»").strip()
    if not text or len(text)>180:
        return None
    for kind,rx in SIGNS:
        if rx.search(text):
            return kind
    return None

def starts(line, sep):
    """Позиции полей с учётом кавычек, в том числе удвоенных в CSV."""
    result=[0]
    quoted=False
    for i,c in enumerate(line):
        if c=='"':
            quoted=not quoted
        elif c==sep and not quoted:
            result.append(i+1)
    return result

class Columns:
    """Активные подписи полей таблицы в пределах одного текстового объекта."""
    def __init__(self,csv=False):
        self.csv=csv
        self.sep=None
        self.labels=[]

    def row(self,line):
        if not line.strip():
            self.labels=[]
            self.sep=None
            return lambda pos:None
        if not any(c in line for c in (';',',','\t')):
            if not self.csv:
                return lambda pos:None
            if not any(ch.isdigit() for ch in line):
                kind=label(line)
                self.labels=[kind] if kind else []
                self.sep=None
            return lambda pos: self.labels[0] if self.labels and not self.sep and re.fullmatch(r'[ "\'+().0-9-]+',line) else None
        sep=self.sep if self.sep and self.sep in line else next(c for c in ('\t',';',',') if c in line)
        offsets=starts(line,sep)
        if not any(ch.isdigit() for ch in line):
            hints=[label(line[i:j-1]) for i,j in zip(offsets,offsets[1:]+[len(line)+1])]
            if any(hints):
                self.sep,self.labels=sep,hints
        if self.sep!=sep or len(self.labels)!=len(offsets):
            return lambda pos:None
        return lambda pos:self.labels[bisect_right(offsets,pos)-1]

def classify(line, header, proposal, field, exclude, checks):
    """Возвращает только один тип на диапазон или резервирует служебный номер."""
    for m in CANDIDATE.finditer(line):
        a,b=m.span()
        raw=m[0]
        digits=re.sub('[^0-9]','',raw)
        left=line[max(0,a-120):a]
        hint=label(left)
        if not hint and (OTHER_ID.search(left) or (exclude and not left.strip())):
            hint='OTHER'
        if not hint:
            hint=field(a)
        if not hint and not left.strip(' \t"«'):
            hint=label(header)
        if proposal and proposal[1:3]==(a,b):
            kind=proposal[0]
            if kind in ('SNILS','PHONE','INN') and not hint:
                hint=kind
            if kind in ('PASSPORT','PAN','ACCOUNT'):
                yield None,None,a,b,'',False
                continue
        grouped=m.lastgroup=='grouped'
        bare=raw.isdigit()
        phone=m.lastgroup in ('full','short')
        if grouped and digits.startswith(('7','8')) and (hint=='PHONE' or
                (hint!='SNILS' and '-' not in raw and digits.startswith(('79','89')))):
            grouped=False
            phone=True
        formatted=phone and not bare
        snils=len(digits)==11 and checks['SNILS'](digits)
        inn=len(digits)==10 and checks['INN'](digits)
        if hint=='OTHER' and bare:
            yield None,None,a,b,'',False
            continue
        if grouped or (hint=='SNILS' and bare):
            if snils:
                why='Группы 3–3–3–2' if grouped else 'Подпись поля СНИЛС'
                yield 'SNILS','number_snils',a,b,why+' и верное контрольное число.',False
            else:
                yield 'SNILS','linked_partial',a,b,'Число цифр или контрольное число СНИЛС не совпадает. Уточните значение.',True
            continue
        if hint=='INN' and bare and len(digits)==10:
            if inn:
                yield 'INN','number_inn',a,b,'Поле ИНН. Проверены длина и контрольная цифра.',False
            else:
                yield None,None,a,b,'',False
            continue
        if phone and (formatted or hint=='PHONE' or len(digits)==10 or digits[1] in '9348'):
            if len(set(digits))<2 and hint!='PHONE':
                continue
            if raw.startswith('+'):
                why='Код +7 и десять цифр номера.'
            elif hint=='PHONE':
                why='Поле телефона. Проверены длина и структура номера.'
            elif len(digits)==10:
                why='Десять цифр с начальной 9. Код страны не указан.'
            elif digits[1]=='9':
                why='Одиннадцать цифр с началом 79 или 89 соответствуют мобильному номеру.'
            else:
                why='Структура соответствует российскому телефону с кодом зоны. Нужна сверка.'
            ambiguous=bool(bare and hint!='PHONE' and (snils or inn))
            if ambiguous:
                why+=' Совпадение контрольных цифр другого реквизита возможно случайно. Проверьте назначение номера.'
            if formatted and hint in ('SNILS','INN'):
                why+=' Формат телефона противоречит подписи поля.'
            review=ambiguous or (len(digits)==10 and not hint) or (formatted and hint in ('SNILS','INN')) or (len(digits)==11 and digits[1]!='9' and not hint and not raw.startswith('+'))
            yield 'PHONE','phone_context',a,b,why,review
        elif snils and bare:
            yield 'SNILS','number_snils',a,b,'Одиннадцать цифр. Контрольное число СНИЛС совпало. Подпись отсутствует.',True
    for m in PART.finditer(line):
        if label(line[max(0,m.start()-64):m.start()])=='PHONE':
            n=len(m[0].lstrip('+'))
            yield 'PHONE','phone_incomplete',*m.span(),f'Указано {n} из 11 ожидаемых цифр телефона.',True
