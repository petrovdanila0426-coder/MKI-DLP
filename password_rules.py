"""Детерминированное распознавание значений паролей. Наружу передаются только границы и объяснения."""
from dataclasses import dataclass
import re
from numbers_ru import starts
from statistics_rules import features, STOP, placeholder

QUOTES={'"':'"',"'":"'",'«':'»','“':'”','„':'“','\x60':'\x60'}
BLANK=re.compile(r'(?i)^(?:[\s*•█●_….\-]+|x{4,}|х{4,}|n/?a|\$[\w]+|\{\{.*?\}\}|%[\w]+%|\[[^\]]*(?:hidden|скрыт|удал[её]н|redacted)[^\]]*\])$')
# Подписи могут встречаться и в инструкциях, и в сообщениях об ошибке.
NONVALUE=re.compile(
 r'(?i)^(?:неизвест\w*|это\b|раз в\b|раз каждые\b|нужно\b|есть|нужен|без пароля|доступен|заблокирован|находится|соответствует|будет|нельзя|можно|значение|used|status|valid|password reset|восстановить|отменён|очищен|меняйте|менять|временно недоступ\w*|выслан\w*|просрочен\w*|восстанов\w*|скину|потом|придёт|отправлю|не\b|нет\b|отсутств\w*|невер\w*|неправил\w*|ошиб\w*|ист[её]к\w*|'
 r'недействител\w*|забыт\w*|обновл[её]н\w*|задан\b|успешно\b|сброшен\w*|скрыт\w*|'
 r'долж\w*|содерж\w*|миним\w*|максим\w*|длин[ао]\w*|треб\w*|запрещ\w*|'
 r'обязател\w*|разреш\w*|кажды\w*|поменя\w*|измен(?![0-9])\w*|смен\w*|введ\w*|'
 r'придума\w*|проверь\w*|использу\w*|совпад\w*|ввод\w*|повтор\w*|поле\b|'
 r'пришл\w*|пришлю|сообщ\w*|переда\w*|отправ\w*|напиш\w*|будет|нуж\w*|'
 r'сегодня|завтра|позже|отдельно|исправ\w*|никому|ожида\w*|указа\w*|уже|'
 r'сейчас|ниже|привет|просьба|спасибо|секунду|пока|потом|через|снова|установлен\w*|'
 r'changed|please|must|has|was|will|should|generated|expired|incorrect|invalid|'
 r'reset|failed|missing|forgotten|policy|length|requirements?|required|not|none|null|enter|'
 r'at least|minimum|maximum|strength|protected|confirmation|hidden|redacted|empty|unknown|'
 r'от\s+\d+|из\s+\d+|не менее|\d+\s*(?:знак\w*|символ\w*|characters?|букв\w*|цифр\w*))(?=\s|$|[.,!:?])')
NEXT_FIELD=re.compile(r'(?i)(?:^|[\s,;])(?:логин|login|user(?:name)?|имя пользователя|телефон|тел|дата|фио|инн|снилс|адрес|карта|пароль|pass(?:word|wd)?|pwd|роль|role|примечание|id|номер|код доступа)\s*[:=]')
HEADERS=re.compile(r'(?i)^(?:логин|login|username|имя пользователя|пользователь|user|роль|role|отдел|подразделение|должность|организация|сотрудник|группа|сайт|сервис|фио|телефон|примечание|номер|дата|id|снилс|инн|имя|пароль|password|pwd|passwd)$')
BRIDGE=re.compile(r'(?i)^(?:секунду|минутку|ниже|сейчас|подожди|сейчас пришлю|вот он|вот|держи|смотри ниже|вот такой|(?:я )?(?:сейчас )?посмотрю(?: и уточню)?|сейчас уточню|сейчас найду)[\s,.:!-]*$')
LEAD=re.compile(r'(?i)^(?:(?:вспомнил[а]?|наш[её]л|нашла|уточнил[а]?),? +)?(?:вот он|вот|держи|ниже)\s*[,.:—–-]?\s+')
# Свободные слова после предлога допускаются только до явного разделителя.
PURPOSE=(r'(?:[ ]+(?:для|от|к|на|в)[ ]+(?:'
         r'[\w.-]+(?:[ ]+[\w.-]+){0,6}(?=[ ]*[:=]|[ ]+-[ ])|'
         r'[\w.-]+(?:[ ]+(?:в|на|к|для|от|уч[её]тной|личного|рабочего|базы)[ ]+[\w.-]+)?))?')
QUALIFIER=r'(?:[ ]+(?:это|теперь|выдан|измен[её]н на|высылаю|передаю ниже|передаю|сообщаю|отправляю|будет таким|такой|ниже|is))?'
DELIM=re.compile(r'[ \t]*(?:=>|->|[:=-])[ \t]*')
# Одиночный кандидат без подписи. Нужна смесь классов и достаточно частые переходы.
TOKEN=re.compile(r'''(?<![\w./@-])[\w~!@#$%^&*+=?<>|\\/:(){}\[\].-]{8,128}(?![\w./@-])''')
TECH=re.compile(r'(?i)^(?:[0-9a-f]{12,128}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[a-z]+[-_]\d+(?:[-_]\d+)*|[a-z0-9_-]+={1,2})$')
TECH_FIELD=re.compile(r'(?i)\b(?:token|access[_-]?token|bearer|api[_-]?key|токен|sha-?256|hash|uuid|id|checksum|хеш|идентификатор(?: сборки| транзакции| запроса)?|build[_ -]?id|артикул|версия)\s*[:=]?\s*$')
TECH_VALUE=re.compile(r'(?i)^(?:ghp_|gho_|sk-|aiza|https?://|www\.|(?:api[_-]?key|token|access[_-]?token|bearer|hash|uuid|id|sha-?256|checksum)=)')
COMMON=re.compile(r'(?i)^(?:pass|qwerty|qwertyuiop|йцукен|admin|password|p@ssw[o0]rd|passw0rd|пароль|asdfgh|zxcvbn|letmein)[!@#$%_.\-]*\d{2,}[!@#$%_.\-]*$')

@dataclass(frozen=True)
class Hit:
    a:int
    b:int
    rule:str
    note:str
    cover:tuple
    review:bool=False

def plausible(value,strict=False,quoted=False):
    v=value.strip()
    if not v or '█' in v or placeholder(v) or BLANK.fullmatch(v):return False
    if re.fullmatch(r'(?i)\*{4,}[0-9]{1,4}',v):return False
    if v.casefold().strip('*[]<>_ .') in {'скрыто','скрыт','hidden','удалено','redacted'}:return False
    if quoted:return True
    lower=v.casefold().strip(' .!?,')
    if not lower or lower in STOP or lower in ('ваш','свой','был','для','от','подтверждение','request','is','здесь','here','один раз'):return False
    if NONVALUE.match(v) and not re.fullmatch(r'(?=\S*[0-9])(?=\S*[A-Za-zА-Яа-яЁё])\S+',v):return False
    if strict and HEADERS.fullmatch(v):return False
    if NEXT_FIELD.match(v) or re.match(r'(?i)^(?:номер|мой номер|телефон|снилс|инн|карта|логин|login|user)\s+',v):return False
    if strict:
        if len(v)>180 or len(v.split())>7:return False
        if re.search(r'(?i)^(?:для|от|в|по|чтобы|на|вот|про|вы|я|он|при|как|тут|это|у|нельзя|который|и|to|for|in|a|the|of|you)\s',v):return False
        if any(c.isdigit() for c in v) or re.search(r'[!@#$%^&*+=_?~]',v):return True
        return bool(re.fullmatch(r'[A-Za-zА-Яа-яЁё]{3,48}',v))
    return True

def read_value(s,pos,limit):
    """Границы значения в кавычках либо до конца поля, с учётом соседних реквизитов."""
    while pos<limit and s[pos].isspace():pos+=1
    if pos>=limit:return None
    if s[pos] in QUOTES:
        endquote=QUOTES[s[pos]]
        i=pos+1
        while i<limit:
            if s[i]=='\\':
                i+=2
                continue
            if s[i]==endquote:
                if i+1<limit and s[i+1]==endquote:
                    i+=2
                    continue
                return pos+1,i,i+1,True
            i+=1
        return pos+1,limit,limit,True
    end=limit
    for m in (NEXT_FIELD.search(s,pos,limit),re.compile(r'[\t]|[,;](?=\s|$)|[.!?](?=\s+[А-ЯЁA-Z])').search(s,pos,limit)):
        if m:end=min(end,m.start()+(1 if s[m.start()] in '.!?' else 0))
    end=pos+len(s[pos:end].rstrip())
    return pos,end,end,False

class PasswordRules:
    def __init__(self,policy):
        self.policy=policy
        names=sorted({r.pattern for r in policy.rules},key=len,reverse=True)
        words='|'.join(re.escape(n).replace(r'\ ',r'[ _-]+') for n in names)
        key=r'(?:(?:db|database|admin|user|root|wifi|wi-fi|app|new|old|temp|current|login|system|auth|service)[_.-])?(?:'+(words or r'(?!)')+r')'
        self.label=re.compile(r'''(?ix)(?<!\w)(?P<quote>["']?)'''+key+r'''(?!\w)(?P=quote)'''+PURPOSE+QUALIFIER)
        self.head=re.compile(r'(?i)(?:(?:новый|старый|временный|текущий|мой|ваш|разовый|рабочий|личный|резервный|new|old|temporary|current|user|admin|wifi|wi-fi)[ ]+)?'+key+PURPOSE)
        self.suffix=re.compile(r'(?i)(?<!\w)(?:'+key+PURPOSE+QUALIFIER+r'|для входа используй)[\s:=\-]*$')

    def heading(self,s):
        return bool(s and len(s)<160 and self.head.fullmatch(s.strip(' "\'«»:.=\t')))

    def above(self,history):
        distance=0
        for line in reversed(history):
            distance+=1
            if not line.strip() or BRIDGE.fullmatch(line):continue
            if re.search(r'(?i)\b(?:не сообщайте|не передавай\w*|забыл\w*|придумайте|смените|требования к|введите|reset|enter)\b',line):return 0
            return distance if self.suffix.search(line) else 0
        return 0

    def assignments(self,line):
        matches=list(self.label.finditer(line))
        covered=0
        for ix,m in enumerate(matches):
            if m.start()<covered:continue
            pos=m.end()
            delim=DELIM.match(line,pos)
            explicit=bool(delim)
            if delim and delim[0]=='-' and line[delim.end():].casefold().split(' ',1)[0] in ('reset','policy','manager','protected','length','change'):continue
            if delim:pos=delim.end()
            elif pos==len(line) or not line[pos].isspace():continue
            if not explicit and re.search(r'(?i)(?:введите|придумайте|смени(?:те)?|напомните|запомните|сбросить|не сообщайте|не передавайте|enter|reset)\s*$',line[max(0,m.start()-40):m.start()]):continue
            limit=len(line)
            if ix+1<len(matches):
                other=matches[ix+1]
                if DELIM.match(line,other.end()) and line[pos:pos+1] not in QUOTES:
                    limit=other.start()
                    while limit>pos and line[limit-1] in ' ,;\t':limit-=1
            data=read_value(line,pos,limit)
            if not data:continue
            a,b,end,quoted=data
            value=line[a:b]
            if not quoted:
                neighbor=re.search(r'(?i)\s+(?:и\s+)?(?:телефон|номер|логин|login|инн|снилс|паспорт|карта)\s+(?=[+\d\w])',value)
                if neighbor:
                    end=b=a+neighbor.start()
                    value=line[a:b]
            if not plausible(value,not explicit,quoted):continue
            spoken=bool(re.search(r'(?i)\b(?:измен[её]н на|теперь|такой|is)$',m[0]))
            if not explicit and not quoted and not spoken and not any(c.isdigit() for c in value) and value.isalpha():
                if value.islower() and value.casefold() not in ('qwerty','admin','password','йцукен','асдфг','pass'):continue
            covered=end
            note='Рядом с подписью пароля найдено значение в кавычках.' if quoted else ('Поле пароля содержит значение после разделителя.' if explicit else 'Значение следует за подписью пароля в тексте.')
            # Внутри объекта с ключами оставляем имена и кавычки.
            whole=(a,b) if m['quote'] else (m.start(),end)
            yield Hit(a,b,'password_field',note,whole)

    def previous(self,line,history):
        distance=self.above(history)
        if not distance or BRIDGE.fullmatch(line.strip()):return
        if re.search(r'(?i)\b(?:логин|login)\s+(?:пароль|password)\s*$',list(history)[-distance]):return
        if NEXT_FIELD.search(line) or re.match(r'(?i)^\s*(?:мой|моя|наш|ваш|номер|телефон|контакт|позвоните)\b',line):return
        if any(c in line for c in (';','\t')):return
        pos=len(line)-len(line.lstrip())
        m=LEAD.match(line[pos:])
        if m:pos+=m.end()
        info=read_value(line,pos,len(line))
        if not info:return
        a,b,_,quoted=info
        v=line[a:b]
        if not plausible(v,True,quoted):
            # Короткая фраза после отдельного заголовка с двоеточием.
            marker=list(history)[-distance].rstrip()
            phrase=marker.endswith((':','=')) and re.fullmatch(r'[A-Za-zА-Яа-яЁё]+(?: [A-Za-zА-Яа-яЁё]+){1,5}',v)
            if not phrase or not plausible(v) or re.match(r'(?i)^(?:добрый|доброе|спасибо|на|для|в|я|до|прошу|смотри|как|это|у|буду|тут|всем|уже|ниже|инструкция|данные|привет)\b',v):return
        if v.casefold() in {'мой','вот','наш','ваш','это','хорошо','готово','уточню','секунду','держи'}:return
        if not quoted and (re.search(r'(?i)^(?:ой|блин|смотри|вот|добрый|сегодня|новый пароль|пароль|password)\b',v) or
                           re.search(r'\w+\s*[:=]\s+',v) or self.heading(v)):return
        yield Hit(a,b,'password_line',f'Подпись поля пароля выше. Расстояние до значения — {distance} стр.',(a,b))

    def login_pair(self,line):
        # В паре с распространённым служебным логином защищаем только вторую часть.
        m=re.fullmatch(r'(?i)\s*(?:admin|administrator|root|админ|администратор)\s*:\s*([^\s:]{3,128})\s*',line)
        if m and plausible(m[1],True) and (any(c.isdigit() for c in m[1]) or m[1].casefold() in ('admin','root','qwerty','йцукен')):
            yield Hit(*m.span(1),'password_pair','Возможный пароль после имени учётной записи и двоеточия.',m.span(1),True)

    def standalone(self,line):
        if not any(c.isdigit() or c in '!@#$%^&*?~+=' for c in line):return
        for m in TOKEN.finditer(line):
            s=m[0]
            if TECH_FIELD.search(line[max(0,m.start()-40):m.start()]) or TECH_VALUE.match(s) or TECH.fullmatch(s):continue
            if not any(c.isalpha() for c in s):continue
            if not any(c.isdigit() for c in s) and (len(s)<12 or sum(c in '!@$#%^&*?~+=' for c in s)<2):continue
            if re.search(r'@\w+[\w.-]*\.[a-zA-Zа-яА-Я]{2,}$',s) or re.search(r'(?i)\.(?:exe|py|dll|pdf|txt|docx|xlsx|zip)$',s):continue
            if re.fullmatch(r'(?i)[a-zа-яё]{2,}[-_.]?\d{1,8}[.!]?',s) and not COMMON.fullmatch(s) and not (s.endswith('!') and sum(c.isupper() for c in s)>1):continue
            n,h,unique,nums,upper,lower,special,changes=features(s)[:8]
            if COMMON.fullmatch(s):
                note='Типичная комбинация для пароля. Подпись отсутствует.'
            elif upper and lower and unique>=.65 and ((n>=10 and h>=3.0 and s.endswith('!') and sum(c.isupper() for c in s)>=2 and nums>=.2) or (changes>=.42 and (
                (special and h>=2.7 and n>=8 and sum(c in '!@$#%^&*?~+=' for c in s)>=1) or
                (special and n>=self.policy.min_length and h>=3.15 and changes>=.45) or
                (n>=12 and h>=3.35 and changes>=.57 and nums>=.15) or
                (n>=24 and h>=4.0)))):
                note=f'Возможный пароль без подписи. Энтропия {h:.2f} бит/символ, смена классов символов {changes:.0%}.'
            else:continue
            yield Hit(m.start(),m.end(),'secret_math',note,m.span(),True)

class PasswordColumns:
    """Сохраняет границы полей для точной замены в исходной строке."""
    def __init__(self,rules,csv):
        self.rules=rules
        self.csv=csv
        self.sep=None
        self.cols=set()
        self.width=0

    def values(self,line):
        if not line.strip():
            if not self.csv:self.cols.clear()
            return
        sep=self.sep if self.sep and self.sep in line else next((d for d in ('\t',';',',','|') if d in line),None)
        if not sep and not self.csv:return
        offsets=starts(line,sep) if sep else [0]
        spans=list(zip(offsets,offsets[1:]+[len(line)+1]))
        fields=[line[a:b-1].strip() for a,b in spans]
        labels={i for i,f in enumerate(fields) if self.rules.heading(f)}
        if self.cols and self.sep==sep and len(fields)==self.width and labels and not any(HEADERS.fullmatch(f.strip('"')) for i,f in enumerate(fields) if i not in labels):
            labels=set()
        if len(fields)==2 and labels=={0} and not HEADERS.fullmatch(fields[1].strip('"')) and plausible(fields[1]):
            a,b=spans[1]
            b-=1
            if b-a>=2 and line[a]=='"' and line[b-1]=='"':a,b=a+1,b-1
            if a<b:yield Hit(a,b,'password_cell','Заполнено поле рядом с подписью пароля.',(a,b))
            return
        if labels and (self.csv or any(HEADERS.fullmatch(f.strip('"')) for i,f in enumerate(fields) if i not in labels)):
            self.sep,self.cols,self.width=sep,labels,len(fields)
            return
        if self.cols and self.sep==sep and len(fields)==self.width:
            for i in sorted(self.cols):
                a,end=spans[i]
                b=end-1
                a+=len(line[a:b])-len(line[a:b].lstrip())
                b=a+len(line[a:b].rstrip())
                if b-a>=2 and line[a]=='"' and line[b-1]=='"':a,b=a+1,b-1
                if plausible(line[a:b]):
                    yield Hit(a,b,'password_cell','Значение найдено в столбце пароля.',(a,b))
