"""Денежные величины и проценты. Локальные правила, без сохранения исходных сумм."""
import re
from numbers_ru import starts

# Код, название, базовая тяжесть, признаки назначения суммы.
RULES = (
    ('COST', 'Себестоимость', 45, r'себестоимост[ьи]|затраты на производство|производственные издержки'),
    ('BUY_PRICE', 'Закупочная цена', 40, r'закупочн\w* (?:цен\w*|стоимост\w*)|(?:цен\w*|стоимост\w*) (?:закупки|приобретения|поставщика)|закупили|закупаем по|закупочная'),
    ('CONTRACT', 'Сумма договора', 40, r'(?:сумм[аыеу]|цен[аыеу]|стоимост[ьи]) (?:по )?(?:\w+ ){0,2}(?:договор\w*|контракт\w*)|(?:договор|контракт)\w* (?:на сумму|(?:No|№|N|#) [\w./-]+,? (?:на )?сумм[ау])|нмцк'),
    ('PAY', 'Оплата труда', 45, r'оклад\w*|зарплат\w*|заработн\w* плат\w*|з/п|фонд оплаты труда|преми[яию](?: сотрудник\w*)?|зп|к выплате|начислено сотруднику|salary'),
    ('BALANCE', 'Остаток на счёте', 55, r'(?:остат\w*|баланс\w*) (?:денежных средств )?(?:(?:на|по) )?(?:(?:расч[её]тн|банковск|валютн|лицев)\w* )?сч[её]т\w*|на сч[её]те (?:осталось|компании|организации)|доступный остаток'),
    ('PLAN', 'План закупок', 50, r'(?:план\w*|бюджет\w*|объ[её]м\w*) (?:на )?закуп\w*|планиру\w* закуп\w*|планируем\w* (?:сумма|объ[её]м) закупок'),
    ('BUDGET', 'Бюджет проекта', 45, r'бюджет\w* (?:на |по )?(?:\w+ ){0,2}(?:проект\w*|разработк\w*|отдел\w*|подразделени\w*|предприяти\w*|компани\w*|маркетинг\w*|строительств\w*)|смет[аы] проект\w*|проектн\w* бюджет\w*|project budget'),
    ('METRIC', 'Финансовый показатель', 50, r'выручк[аиуе]|прибыл[ьи]|убыт(?:ок|ки|ка|ков)|оборот компании|объ[её]м продаж|валов\w* доход|марж[аиу]|рентабельност[ьи]|чистый доход|ebitda|дебиторск\w* задолженност[ьи]|кредиторск\w* задолженност[ьи]'),
    ('DISCOUNT', 'Индивидуальная скидка', 30, r'(?:индивидуальн\w*|согласованн\w*|персональн\w*|специальн\w*|договорн\w*) скидк\w*|скидк\w* (?:для )?(?:клиент\w*|партн[её]р\w*|заказчик\w*|по договору)'),
    ('EQUIPMENT', 'Стоимость оборудования', 30, r'(?:стоимост[ьи]|цен[аыеу]|затрат[ыаов]* на|расход(?:ы|ов) на) (?:\w+ ){0,4}(?:оборудовани\w*|сервер\w*|станк\w*|техник\w*|лицензи\w*|комплектующ\w*|компьютер\w*|ноутбук\w*|материал\w*|сырья|оснащени\w*)|(?:оборудование|серверы?|станок) (?:стоит|стоят|обош\w*)'),
)
NAMES={k:n for k,n,_,_ in RULES}
WEIGHTS={k:w for k,_,w,_ in RULES}
CUE=re.compile(r'(?<!\w)(?:'+'|'.join('(?P<'+k+'>'+p.replace(' ',r' +')+')' for k,_,_,p in RULES)+r')(?!\w)',re.I)
PRIVATE=re.compile(r'(?i)\b(?:конфиденциально|коммерческая тайна|строго для внутреннего использования|не разглашать)\b')
PUBLIC=re.compile(r'(?i)\b(?:публичн\w* (?:прайс|цен\w*|каталог\w*|отч[её]т\w*)|общедоступн\w* (?:цен\w*|данн\w*)|в открытом доступе|открытый прайс)\b')
STOP=re.compile(r'(?i)(?:\b(?:номер|артикул|инвентарн\w*|дата|телефон\w*|количеств\w*|температур\w*|верс(?:ия|ии)|объ[её]м памяти|заказ|код|паспорт|инн|снилс|пароль|логин|время|розничная цена|проезд|кофе|обед|покупк[аи]|билет\w*|документов|срок|штат|план по количеству)\b|№|#|\bNo\b|[!?;|\t█])')
CUR=r'(?:руб(?:л(?:ей|я|ь|ях|и)|\.?)|р\.|₽|eur|usd|rub|rur|cny|евро|долл(?:ар(?:ов|а|ы)?)?\.?|юан(?:ь|ей|я)|[$€¥])'
SCALE=r'(?:тыс(?:яч(?:и|а|у)?)?|млн|миллион(?:ов|а|ы)?|млрд|миллиард(?:ов|а|ы)?|трлн)\.?'
# Отдельные формы разделителей тысяч. Не разбиваем даты и версии на суммы.
NUM=r'(?:\d{1,3}(?:[ ]{1,3}\d{3}){1,5}(?:[.,]\d{1,2})?|\d{1,3}(?:\.\d{3}){1,5}(?:,\d{1,2})?|\d{1,3}(?:,\d{3}){1,5}(?:\.\d{1,2})?|\d{1,18}(?:[.,]\d{1,2})?)'
AMOUNT=re.compile(r'(?<!\w)(?<!\d[.:,/])(?P<pre>'+CUR+r' *)?(?P<num>'+NUM+r')'
                  r'(?P<scale> *'+SCALE+r')?(?P<unit> *(?:'+CUR+r'|%|процент(?:ов|а)?))?(?!\w|[.,:/]\d)',re.I)
BAD_UNIT=re.compile(r'(?i)^ *(?:г(?:од\w*|\.)|шт\w*|единиц\w*|ед\.|дн\w*|лет|мес\w*|час\w*|сотрудник\w*|чел\w*|символ\w*|мб|гб|кг|документ\w*|экз\w*|квартал\w*|раз\w*)(?!\w)')
SPLIT=re.compile(r'(?<!\d)[.!?] +|(?<=\d)\. +(?=[А-ЯЁA-Z])|[;|\t]')
BOUND=re.compile(r'(?i)(?:^|[ :=\-])(?:руб\.?|рублей|₽|%|usd|eur|rub|[$€])(?:$|[ ,)])')
JOIN=re.compile(r'(?i)^[\s:=,«»"()\-]*(?:(?:равн[аоы]?|состав(?:ля[ею]т|ит|ил[аои]?)|будет|примерно|около|от|до|за|в размере|на сумму|по|это|всего|итого|на|из|и|в|уже|более|менее|за месяц|по проекту)[\s:=,\-]*)*$')
YEAR=re.compile(r'(?:19|20)\d\d$')


def heading(s):
    if not s or len(s)>135 or '█' in s or '*' in s:return False
    s=' '.join(s.split())
    return bool(CUE.search(s) and not AMOUNT.search(s) and not PUBLIC.search(s))


def masked(value):
    count=sum(c.isdigit() for c in value)
    keep=2 if count>=6 else 0
    out=[]
    for c in value:
        if c.isdigit():
            out.append(c if keep>0 else '*')
            keep-=1
        else:out.append(c)
    return ''.join(out)


def near(text,history):
    """Только соседние строки текущего блока, без перехода через пустую строку."""
    context=text
    for part in reversed(history):
        if not part.strip() or len(context)>200 or any(x in part for x in (';','\t','|','█')):break
        if part.rstrip().endswith(('.','!','?')) or AMOUNT.search(part) and not re.search(r'\b20\d\d *год',part,re.I):break
        context=part+' '+context
    return context[-220:]


def candidates(text,history,title='',following=''):
    if not any(x.isdigit() for x in text):return
    prior=near('',history) if history and not title else ''
    if not title and not CUE.search(text) and not CUE.search(prior+text[:96]) and not CUE.search(following):return
    for m in AMOUNT.finditer(text):
        a,b=m.span()
        raw=m['num']
        unit=(m['unit'] or '').strip()
        money=bool(unit or m['scale'] or m['pre'])
        percent=unit=='%' or unit.lower().startswith('процент')
        after=text[b:b+140]
        if BAD_UNIT.match(after) or not any(c.isdigit() and c!='0' for c in raw):continue
        if not money and ('*' in after[:1] or text[max(0,a-1):a] in ('*','█')):continue
        if not money and (len(raw)>12 or re.match(r'^ */\d',after)):continue
        if not money and YEAR.fullmatch(raw) and not title and not re.search(r'[:=] *$',text[max(0,a-6):a]):continue
        before=text[max(0,a-220):a]
        left=SPLIT.split((prior+before)[-220:])[-1]
        right=SPLIT.split(after)[0]

        if re.search(r'(?i)(?:\b(?:телефон|код|инн|паспорт|номер|id|снилс|артикул|no)|[#№]) *[:=]? *$',before):continue
        cue=next(reversed(list(CUE.finditer(left))),None)
        source='В тексте перед значением'
        context=left
        if cue:
            gap=left[cue.end():]
            if cue.lastgroup=='CONTRACT' and money:
                gap=re.sub(r'(?i)(?:№|No|#|номер) *[\w./-]+(?: +от +\d\d[./-]\d\d[./-]\d{4})?', '',gap)
            if re.search(r'(?i)\d *(?:руб\w*|₽|%|eur|usd|[$€])[, ]+(?:а |и )?[а-яёa-z]{3,}',gap) and not re.search(r'(?i)\b(?:до|или)\s*$',gap):continue
            if STOP.search(gap) or (not money and re.search(r'\d',gap)):
                cue=None
        if cue and cue.start()<len(left)-len(before):
            source='В соседних строках'
        if not cue and title and heading(title) and not STOP.search(before):
            context=' '.join(title.split())
            cue=CUE.search(context)
            source='В заголовке поля таблицы'
            if not money and before.strip(' "«»+-'):continue
        if not cue and money:
            context=right
            cue=CUE.search(context)
            if not cue and following and not after.strip(' ,:-') and len(following)<120:
                context=following
                cue=CUE.search(context)
            if cue and not JOIN.fullmatch(context[:cue.start()]):continue
            source='После значения'
        if not cue:continue
        kind=cue.lastgroup
        tail=context[cue.end():]
        if percent and kind not in ('DISCOUNT','METRIC','PAY'):continue
        if kind=='EQUIPMENT' and (PUBLIC.search(before) or PUBLIC.search(right)):continue
        if percent and kind=='DISCOUNT':
            if not re.fullmatch(r'\d{1,3}(?:[.,]\d{1,2})?',raw) or float(raw.replace(',','.'))>100:continue
        if not money and re.fullmatch(r'\d{10,12}',raw):continue
        if not money and not title:
            if not JOIN.fullmatch(tail) and not re.search(r'(?i)(?:[:=]|составляет|равен|равна| -) *$',tail):continue
            if len(re.sub(r'\D','',raw))<3 and kind!='DISCOUNT' and not re.match(r' *- *\d',after):continue
        if not money and re.match(r'^\s*[a-zа-яё]+',after,re.I) and not re.match(r'(?i)^ *(?:и |за |в месяц|после |до |на руки|с ндс)',after):continue
        if not money and re.search(r'\d{1,2}[./]$',before):continue
        private=bool(PRIVATE.search(before+' '+right))
        # Обязательны число, финансовое понятие и подтверждённая связь (70).
        # Единица и локальная пометка уточняют силу признаков, не базовую тяжесть.
        confidence=70+20*int(money or bool(BOUND.search(title)))+10*int(private)
        note=source+' указано назначение суммы. '+('Найден процент.' if percent else 'Найдена сумма с обозначением единицы.' if money else 'Число связано с финансовым полем без явной валюты.')
        if private:note+=' Рядом есть пометка об ограничении раскрытия.'
        yield kind,a,b,note,confidence,private


class Finance:
    """Состояние заголовков ограничено одной таблицей или одним текстовым блоком."""
    def __init__(self,csv=False):
        self.csv=csv
        self.sep=None
        self.titles=[]
        self.single=''

    def scan(self,line,history,header,nxt):
        if not line.strip():
            self.single=''
            self.titles=[]
            self.sep=None
            return
        sep=next((x for x in ('\t',';','|') if x in line),None)
        if sep is None and ',' in line and (self.csv or self.sep==',' or (CUE.search(line) and not any(c.isdigit() for c in line))):
            if self.sep==',' or not re.search(r'\d,\d',line) or '"' in line:
                sep=','
        if sep is None:
            hint=header if heading(header) else ''
            if heading(line) and len(line)<80:
                self.single=line
            elif not re.fullmatch(r'[ +\-«»"0-9.,]+(?:руб\.?|рублей|₽|%|usd|eur|rub|[$€])? *',line,re.I):
                self.single=''
            elif not hint:
                hint=self.single
            yield from candidates(line,history,hint,nxt)
            return
        self.single=''
        offsets=starts(line,sep)
        spans=list(zip(offsets,offsets[1:]+[len(line)+1]))
        fields=[line[a:b-1].strip(' "') for a,b in spans]
        labels=[s if heading(s) else '' for s in fields]
        if any(labels) and not any(AMOUNT.search(s) for s in fields):
            self.titles,self.sep=labels,sep
            return
        if not any(AMOUNT.search(s) for s in fields) and any(f.casefold() in {"номер","артикул","дата","количество","код","позиция","инн","телефон"} for f in fields):
            self.titles=[]
        grid=self.sep==sep and len(self.titles)==len(fields)
        for i,(start,end) in enumerate(spans):
            hint=self.titles[i] if grid else ''
            if not grid and i>0 and labels[i-1] and not labels[i]:hint=labels[i-1]
            for k,a,b,n,c,p in candidates(line[start:end-1],(),hint):
                yield k,a+start,b+start,n,c,p
