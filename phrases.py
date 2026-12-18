"""Поиск целых фраз с сохранением позиций в исходном тексте."""
import re
from detectors import normalize, DASHES

def canonical(s):
    return ' '.join(normalize(s)[0].translate(DASHES).lower().split())

class PhraseIndex:
    def __init__(self, phrases):
        # Сначала длинные альтернативы. Правила из таблиц всегда буквальные.
        parts=[]
        for s in sorted(phrases,key=len,reverse=True):
            text=canonical(s)
            if not text:continue
            prefix=r'(?<!\w)' if re.match(r'\w',text[0]) else ''
            suffix=r'(?!\w)' if re.match(r'\w',text[-1]) else ''
            parts.append(prefix+re.escape(text)+suffix)
        self.rx=re.compile('(?=('+'|'.join(parts)+'))',re.IGNORECASE) if parts else None

    def spans(self,line):
        if not self.rx:return
        # Предварительное сжатие пробелов исключает перебор комбинаций разделителей.
        chars=[]
        offsets=[]
        for i,c in enumerate(line):
            if c.isspace():
                if chars and chars[-1]==' ':continue
                c=' '
            chars.append(c)
            offsets.append(i)
        for m in self.rx.finditer(''.join(chars)):
            a,b=m.span(1)
            yield offsets[a],offsets[b-1]+1

    def preview(self,text):
        for row,s in enumerate(text.split('\n'),1):
            line,index=normalize(s)
            for a,b in self.spans(line.translate(DASHES)):
                yield row,index[a],index[b-1]+1
