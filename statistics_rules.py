import math,re
from collections import Counter
def entropy(s):
    if not s:return 0.
    return -sum(n/len(s)*math.log2(n/len(s)) for n in Counter(s).values())

def features(s):
    n=len(s)
    groups=[0 if c.isdigit() else 1 if c.isupper() else 2 if c.islower() else 3 for c in s]
    counts=Counter(s)
    run=peak=1
    for a,b in zip(s,s[1:]):
        run=run+1 if a==b else 1
        peak=max(run,peak)
    return [n,entropy(s),len(counts)/n,*[groups.count(j)/n for j in range(4)],
            sum(x!=y for x,y in zip(groups,groups[1:]))/n,max(counts.values())/n,
            len(set(zip(s,s[1:])))/n,sum(c in 'aeiou' for c in s.lower())/n,peak/n]

STOP=set('не нет отсутствует отсутствуют указан указанное скрыт скрыто сброшен сменить создан будет был должен повторно самостоятельно неверный обязательно обязателен недействителен отдельно позже завтра вручную просрочен необходимо требуется нужно указан утерян отправлен изменён изменен истёк устарел введите придумайте запрашивается нужен пустой задаётся сбросить изменить забыт отправим задайте подтвердите состоит содержит для от к на и без is not none null missing required hidden enter reset must should your here'.split())
def placeholder(s):
    v=s.casefold().strip()
    return bool(re.fullmatch(r'[*•█_….-]+|\$\{[^}]+\}|\[(?:скрыто|удалено|redacted|hidden)\]|<[^>]+>',v) or
                v in ('закрыто','не указан','не задан','не установлен','введите пароль','введите значение','не заполнен'))

