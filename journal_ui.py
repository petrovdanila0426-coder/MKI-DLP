"""Журнал показывает действия, их участников и связь с проверками."""
import tkinter as tk
from tkinter import ttk
import appearance
from policy import ACTIONS
from report_view import report_time
from catalog_ui import detail, popup
from quarantine import STATES

FILTERS=['Все события','Проверки','Карантин','Пользователи','База данных']
USERS={'Вход','Выход','Отказ входа','Создание записи','Изменение роли','Сброс пароля','Смена пароля'}
CHECKS={'Проверка','Создание очищенной копии','Сохранение оригинала'}
EVENT_LABELS={'Создание записи':'Создана учётная запись','Проверка':'Завершена проверка','Отказ входа':'Неудачный вход',
              'Просмотр оригинала':'Открыт оригинал','Выдана чистая копия':'Выдана чистая копия',
              'Создание очищенной копии':'Создана чистая копия','Сохранение оригинала':'Сохранён оригинал',
              'У администратора':'Возврат на рассмотрение','Только чистая копия':'Разрешена только чистая копия',
              'Разрешена выдача':'Разрешена выдача оригинала'}

def describe(row):
    day,t,*_=report_time(row['time'])
    item=dict(row)
    item['time']=f'{day} {t} МСК'
    event,_,item['basis']=item.get('event','').partition(' | ')
    target=item.get('object','')
    if event in USERS:group='Пользователи'
    elif event in CHECKS:group='Проверки'
    elif item.get('case_id'):group='Карантин'
    else:group='База данных'
    item['group']=group
    item['label']=EVENT_LABELS.get(event,event)
    item['target']=item.get('name') or target
    item['outcome']=''
    if item.get('action') and event=='Проверка':
        severity='Оценки нет' if item.get('score') is None else str(item['score'])+'/100'
        item['outcome']=severity+' · '+ACTIONS[item['action']]
    return item

class Journal:
    def journal_tab(self):
        from interface import bar,button,table
        panel=self.tab('Журнал')
        appearance.section(panel,'Действия пользователей',
            'Здесь видно, кто проверил объект, кто принял решение и какую копию получил оператор. Двойной щелчок открывает подробности.')
        line=bar(panel)
        self.j_filter=tk.StringVar(master=self.root,value=FILTERS[0])
        filt=ttk.Combobox(line,textvariable=self.j_filter,values=FILTERS,width=15,state='readonly')
        filt.pack(side='left',padx=(0,8))
        filt.bind('<<ComboboxSelected>>',lambda e:self.refresh_journal())
        self.search=tk.StringVar(master=self.root)
        entry=ttk.Entry(line,textvariable=self.search,width=17)
        entry.pack(side='left',padx=(0,8),fill='x',expand=True)
        entry.bind('<Return>',lambda e:self.refresh_journal())
        button(line,'Найти',self.refresh_journal,True)
        button(line,'Сбросить',self.reset_filters)
        ttk.Label(panel,text='Поиск по логину, имени файла, дате, действию или UUID проверки.',style='Hint.TLabel').pack(anchor='w')
        self.events=table(panel,[('Дата и время · МСК',196),('Кто',128),('Действие',248),('Объект',200),('При проверке',298)],height=5)
        self.events.bind('<Double-1>',lambda e:self.open_event())
        self.events.bind('<Return>',lambda e:self.open_event())
        self.events.bind('<<TreeviewSelect>>',lambda e:self.event_selection())
        bottom=bar(panel)
        button(bottom,'Подробности',self.open_event,True)
        self.goto_event=button(bottom,'Открыть заявку',self.open_event_case)
        self.goto_event.configure(state='disabled')
        popup(bottom,'Ещё',[('Выгрузить выборку',self.export_log),('Проверить целостность журнала',self.verify_log)])
        self.j_count=ttk.Label(bottom,style='Hint.TLabel')
        self.j_count.pack(side='left',padx=5)
        self.refresh_journal()

    def reset_filters(self):
        self.search.set('')
        self.j_filter.set(FILTERS[0])
        self.refresh_journal()

    def journal_rows(self):
        query=self.search.get().strip().casefold()
        filt=self.j_filter.get() if hasattr(self,'j_filter') else FILTERS[0]
        for row in self.store.journal():
            data=describe(row)
            if filt!=FILTERS[0] and data['group']!=filt:continue
            if query in ' '.join(str(v) for v in data.values() if v is not None).casefold():
                yield data

    def refresh_journal(self):
        from interface import refill
        self.j_rows={str(r['id']):r for r in self.journal_rows()}
        self.goto_event.configure(state='disabled')
        refill(self.events,((key,(r['time'][:-4],r['actor'],r['label'],r['target'],r['outcome'] or '—'))
                            for key,r in self.j_rows.items()))
        self.j_count.configure(text=f'Записей  ·  {len(self.j_rows)}' if self.j_rows else 'Нет совпадений')

    def event_selection(self):
        chosen=self.events.selection()
        item=self.j_rows.get(chosen[0]) if chosen else None
        self.goto_event.configure(state='normal' if item and item.get('case_id') else 'disabled')

    def open_event(self):
        from interface import selected
        r=self.j_rows[selected(self.events)]
        lines=[r['time'], 'Пользователь  ·  '+r['actor'], 'Действие  ·  '+r['label'],'Объект  ·  '+r['target']]
        if r.get('basis'):lines.append('Основание  ·  '+r['basis'])
        if r.get('name'):
            lines.extend(['UUID проверки  ·  '+r['object'],'Оператор  ·  '+r['owner']])
            if r.get('outcome'):lines.append('При проверке  ·  '+r['outcome'])
        if r.get('case_id'):
            lines.append('Сейчас в заявке  ·  '+STATES[r['state']])
            if r.get('reviewer'):lines.append('Последнее решение  ·  '+r['reviewer'])
        detail(self.root,'Событие № '+str(r['id']),'\n\n'.join(lines))

    def open_event_case(self):
        from interface import selected
        row=self.j_rows[selected(self.events)]
        if row.get('case_id'):self.go_case(row['case_id'])
