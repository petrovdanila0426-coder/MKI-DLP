"""Политика определяет способ обнаружения, пороги и режим реагирования."""
import copy
import re
from dataclasses import dataclass, field

from detectors import Scanner
from risk import DEFAULTS

MODES = {'CONTROL':'Автоматический'}
ROLES = {'operator':'Оператор', 'admin':'Администратор'}
STATUS = {'INSPECTED':'Проверено полностью', 'INSPECTION_PARTIAL':'Проверено частично',
          'INSPECTION_FAILED':'Проверка не выполнена'}
LEVELS = {'LOW':'Низкий', 'MEDIUM':'Средний', 'HIGH':'Высокий', 'CRITICAL':'Критический'}
ACTIONS = {'ALLOW':'Можно сохранить', 'ALERT':'Требуется очистка', 'BLOCK':'Передано администратору'}
TYPES = dict(PHRASE='Защищённая фраза',PAN='Номер карты',INN='ИНН',SNILS='СНИЛС',PASSWORD='Пароль',
    PHONE='Телефон',PERSON='ФИО',ADDRESS='Адрес',PASSPORT='Паспорт РФ',BIRTH='Дата рождения',ACCOUNT='Расчётный счёт')
from finance import NAMES
TYPES.update(NAMES)
VERSION='6.4.0'
@dataclass
class Rule:
    code:str
    pattern:str

@dataclass
class Policy:
    mode:str='CONTROL'
    min_length:int=10
    entropy:float=3.0
    rules:list[Rule]=field(default_factory=list)
    phrases:list[str]=field(default_factory=list)
    weights:dict=field(default_factory=lambda:DEFAULTS.copy())

    def clone(self):
        return copy.deepcopy(self)

    def validate(self):
        if self.mode!='CONTROL' or self.weights!=DEFAULTS:raise ValueError('Неверные веса политики.')
        if len(self.phrases)>250:raise ValueError('Допускается до 250 защищённых фраз во всех таблицах.')
        if any(not isinstance(s,str) or not 3<=len(s)<=160 or not any(c.isalnum() for c in s) or '█' in s for s in self.phrases):
            raise ValueError('В первом столбце нужна фраза длиной 3–160 знаков, содержащая буквы или цифры.')
        if len(set(self.phrases))!=len(self.phrases):raise ValueError('Такая защищённая фраза уже есть в одном из справочников.')
        if len(self.rules)>100 or any(not 2<=len(r.pattern)<=100 for r in self.rules):
            raise ValueError('Недопустимый размер справочника.')
        if len({r.pattern.casefold() for r in self.rules})!=len(self.rules):raise ValueError('Повтор шаблона.')

def initial():
    return Policy(rules=[Rule('pass_ru','пароль'),Rule('pass_en','password'),Rule('pass_short','pwd'),Rule('pass_unix','passwd'),Rule('pass_cod','код доступа'),
                         Rule('pass_simple','pass'),Rule('pass_code','passcode'),Rule('pass_phrase','passphrase'),
                         Rule('pass_ru_phrase','парольная фраза'),Rule('pass_en_phrase','access password'),
                         Rule('pass_ru_access','код для входа'),Rule('pass_ru_pass','пароль доступа')])
