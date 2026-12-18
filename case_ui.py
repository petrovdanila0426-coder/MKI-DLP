"""Очередь и решения в основном окне приложения."""
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import appearance
import decisions
from policy import LEVELS
from quarantine import Quarantine, STATES, STORAGE, preview, blocked, save_verified, digest
from report_view import ReportWindow, report_time, RED, TEAL, AMBER, INK, WHITE
from inspection import read_file, inspect

def clear(page):
    for w in page.winfo_children():w.destroy()

def filter_cases(items,state,kind,query):
    query=query.strip().casefold()
    for r in items:
        if state and r['state']!=state:continue
        if kind and r['kind']!=kind:continue
        day,t,*_=report_time(r['created_at'])
        if query and query not in ' '.join((r['name'],r['id'],r['login'],day,t)).casefold():continue
        yield r

class CaseUI:
    def setup_cases(self):
        self.cases=Quarantine(self.store)
        self.queue_name='Заблокированные' if self.role=='admin' else 'Мои заявки'
        self.queue_page=self.tab(self.queue_name)
        self.case_state=tk.StringVar(master=self.root,value='Все состояния')
        self.case_kind=tk.StringVar(master=self.root,value='Все объекты')
        self.case_query=tk.StringVar(master=self.root,value='')
        self.inbox()

    def new_request(self,kind):
        if self.role!='operator':raise PermissionError('Войдите под оператором.')
        self.source.set(kind)
        self.manual_request.set(True)
        self.sync_request()
        self.toggle_source()
        self.open_page('Новая проверка')
        if kind=='file':
            self.path.set('')
            self.choose_file()

    def inbox(self):
        from interface import table,bar,button,refill
        page=self.queue_page
        clear(page)
        admin=self.role=='admin'
        appearance.section(page,'Решения по заявкам' if admin else 'Запросы администратору',
            'Выберите строку, чтобы проверить объект и принять решение.' if admin else
            'Заявки создаются при блокировке или по вашему запросу. Все остальные отчёты находятся в истории проверок.')
        actions=bar(page)
        if not admin:
            button(actions,'Заявка на текст',lambda:self.new_request('text'),True)
            button(actions,'Заявка на файл',lambda:self.new_request('file')).configure(style='Soft.TButton')
        def open_item():
            if tree.selection():self.show_case(tree.selection()[0])
        op=button(actions,'Открыть',open_item,admin)
        button(actions,'Обновить',lambda:reload())
        filters=bar(page)
        states={'Все состояния':'',**{title:code for code,title in STATES.items()}}
        kinds={'Все объекты':'','Текст':'TEXT','Файл':'FILE'}
        for var,values,width in [(self.case_state,states,20),(self.case_kind,kinds,12)]:
            cb=ttk.Combobox(filters,textvariable=var,values=list(values),width=width,state='readonly')
            cb.pack(side='left',padx=(0,6))
            cb.bind('<<ComboboxSelected>>',lambda e:reload())
        ttk.Label(filters,text='Поиск',style='Hint.TLabel').pack(side='left',padx=(4,6))
        entry=ttk.Entry(filters,textvariable=self.case_query,width=12)
        entry.pack(side='left',fill='x',expand=True,padx=(0,6))
        entry.bind('<Return>',lambda e:reload())
        def reset():
            self.case_state.set('Все состояния')
            self.case_kind.set('Все объекты')
            self.case_query.set('')
            reload()
        button(filters,'Найти',lambda:reload())
        button(filters,'Сбросить',reset)
        feedback=ttk.Label(page,style='Hint.TLabel',wraplength=680)
        feedback.pack(fill='x',pady=(4,6))
        feedback.bind('<Configure>',lambda e:feedback.configure(wraplength=max(180,e.width-4)))
        cols=[('Состояние',205),('Объект',195),('Балл',72)]+([('Оператор',126)] if admin else [])+[('Дата и время · МСК',193),('№ заявки',118)]
        tree=table(page,cols,height=5)
        blank=tk.Frame(page,bg=WHITE,highlightthickness=1,highlightbackground='#D9E3F0')
        empty_title=tk.Label(blank,bg=WHITE,fg=INK,font=('Segoe UI',15,'bold'))
        empty_title.pack(pady=(18,6))
        empty_tip=tk.Label(blank,bg=WHITE,fg='#52637A',font=('Segoe UI',12),wraplength=550,justify='center')
        empty_tip.pack(padx=16,pady=(0,12))
        def selection(event=None):
            op.configure(state='normal' if tree.selection() else 'disabled')
        def reload():
            data=self.cases.items()
            rows=[]
            for r in filter_cases(data,states[self.case_state.get()],kinds[self.case_kind.get()],self.case_query.get()):
                day,t,*_=report_time(r['created_at'])
                values=[STATES[r['state']],r['name'],r['score'] if r['score'] is not None else '—']
                if admin:values.append(r['login'])
                rows.append((r['id'],values+[day+'  '+t,r['id'][:8]]))
            refill(tree,rows)
            if rows:
                blank.pack_forget()
                if not tree.master.winfo_manager():tree.master.pack(fill='both',expand=True,pady=(4,6))
                for rid,vals in rows:
                    color={'WAIT':'wait','ALLOW':'allow','CLEAN':'allow','DENY':'deny'}.get(states[vals[0]])
                    if color:tree.item(rid,tags=(color,))
                feedback.configure(text=f'Показано {len(rows)} из {len(data)}. Поиск по имени, дате или номеру заявки.')
                tree.selection_set(rows[0][0])
                tree.focus(rows[0][0])
            else:
                tree.master.pack_forget()
                blank.pack(fill='both',expand=True,pady=(4,6))
                feedback.configure(text='Поиск по имени файла, дате или номеру заявки.')
                empty_title.configure(text='По фильтрам ничего не найдено' if data else 'Заявок пока нет')
                empty_tip.configure(text='Нажмите «Сбросить», чтобы увидеть весь список.' if data else
                    'Когда оператор отправит объект, он появится здесь.' if admin else
                    'Для первой заявки нажмите «Заявка на текст» или «Заявка на файл». После отправки здесь появится решение администратора.')
            selection()
        tree.bind('<<TreeviewSelect>>',selection)
        tree.bind('<Double-1>',lambda e:open_item())
        tree.bind('<Return>',lambda e:open_item())
        self.case_tree=tree
        reload()

    def go_case(self,rid):
        self.open_page(self.queue_name)
        self.show_case(rid)

    def show_case(self,rid):
        from interface import bar,button
        r=self.cases.row(rid)
        state=r['state']
        page=self.queue_page
        report=self.cases.report(rid)
        clear(page)
        admin=self.role=='admin'
        alive=state not in ('ISSUED','DELETED')
        can_review=admin and alive and r['owner']!=self.store.uid
        actions=bar(page)
        button(actions,'К списку',self.inbox)
        if can_review:
            button(actions,'Просмотреть текст',lambda:self.show_source(rid))
            button(actions,'Проверить заново',lambda:self.recheck(rid))
        if not admin and state in ('ALLOW','CLEAN'):
            button(actions,'Сохранить оригинал…' if state=='ALLOW' else 'Сохранить чистую копию…',
                   lambda:self.issue_case(rid,state=='CLEAN'),True)
        label=STORAGE[r['storage']] if alive else 'Содержимое удалено из активной очереди.'
        ttk.Label(page,text=f"Оператор   {r['login']}     ·     {label}",style='Hint.TLabel',wraplength=730).pack(anchor='w')
        if not admin and state=='WAIT':
            ttk.Label(page,text='Решение ещё не принято. После разрешения здесь появится кнопка сохранения.',style='Hint.TLabel',wraplength=670).pack(anchor='w')
        if r['comment']:
            note=f"Основание  ·  {r['comment']}      /      {r['reviewer']}"
            text=tk.Text(page,height=2,width=28,font=('Segoe UI',11),wrap='word',padx=9,pady=4,
                         fg=INK,bg=WHITE,relief='flat')
            text.insert('1.0',note)
            text.configure(state='disabled')
            text.pack(fill='x',pady=(4,0))
        if can_review:
            self.decision_form(page,r,report)
        elif admin and alive:
            ttk.Label(page,text='Собственную заявку может рассмотреть другой администратор.').pack(anchor='w')
        ReportWindow(page,report,report.get('thresholds'),self.copy_text,None)

    def decision_form(self,page,r,report):
        codes=decisions.options(r['state'],report)
        available={decisions.ACTIONS[code]:code for code in codes}
        line=ttk.Frame(page,style='Panel.TFrame',padding=(12,8))
        line.pack(fill='x',pady=(7,8))
        line.columnconfigure(1,weight=1)
        ttk.Label(line,text='1   Действие',style='Help.TLabel').grid(row=0,column=0,sticky='w',pady=(0,4))
        ttk.Label(line,text='2   Основание',style='Help.TLabel').grid(row=0,column=1,sticky='w',pady=(0,4))
        action=tk.StringVar(master=page,value='Выберите действие')
        basis=tk.StringVar(master=page,value='Сначала выберите действие')
        choice=ttk.Combobox(line,textvariable=action,state='readonly',values=list(available),width=23)
        choice.grid(row=1,column=0,sticky='ew',padx=(0,10))
        reasons=ttk.Combobox(line,textvariable=basis,state='disabled',width=17)
        reasons.grid(row=1,column=1,sticky='ew',padx=(0,10))
        def commit():
            code=available.get(action.get())
            reason=basis.get()
            decisions.validate(code,reason)
            prompt=decisions.PROMPTS[code]
            if code=='DELETED' and r['storage'] in ('MOVED','MOVING','INPUT'):
                prompt+=' Это может быть единственный экземпляр.'
            msg=f"{r['name']}\n{action.get()}\nОснование — {reason}\n\n{prompt}\n\nПодтвердить решение?"
            if not messagebox.askyesno('Решение по заявке',msg,default='no',parent=self.root):return
            self.cases.decide(r['id'],code,reason,confirm_delete=code=='DELETED')
            self.show_case(r['id'])
        apply=ttk.Button(line,text='Применить',state='disabled',style='Primary.TButton',command=commit)
        apply.grid(row=1,column=2,sticky='ew')
        note=ttk.Label(line,text='',style='Help.TLabel',wraplength=620)
        note.grid(row=2,column=0,columnspan=3,sticky='ew',pady=(5,0))
        note.bind('<Configure>',lambda e:note.configure(wraplength=max(180,e.width-4)))
        def change(event):
            code=available[action.get()]
            basis.set('Выберите основание')
            reasons.configure(state='readonly',values=decisions.REASONS[code])
            apply.configure(state='disabled',style='Danger.TButton' if code=='DELETED' else 'Primary.TButton',
                            text='Удалить…' if code=='DELETED' else 'Применить')
            note.configure(text=decisions.PROMPTS[code])
        def enable(event):
            code=available.get(action.get())
            if basis.get() in decisions.REASONS.get(code,()):
                apply.configure(state='normal')
                note.configure(text=basis.get()+'  ·  '+decisions.PROMPTS[code])
        choice.bind('<<ComboboxSelected>>',change)
        reasons.bind('<<ComboboxSelected>>',enable)
        self.decision_widgets=(choice,reasons,apply)

    def show_source(self,rid):
        from interface import bar,button
        if not messagebox.askyesno('Исходные сведения','Показать текст без маскирования? Просмотр будет записан в журнал.',
                                   default='no',parent=self.root):return
        value=preview(*self.cases.review(rid))
        page=self.queue_page
        clear(page)
        row=bar(page)
        button(row,'К решению',lambda:self.show_case(rid),True)
        ttk.Label(row,text='Исходный текст   ·   до 60 000 знаков',style='Hint.TLabel').pack(side='left')
        view=tk.Text(page,wrap='word',font=('Segoe UI',12),fg=INK,bg=WHITE,padx=14,pady=12,relief='flat',width=32)
        scroll=ttk.Scrollbar(page,orient='vertical',command=view.yview)
        scroll.pack(side='right',fill='y')
        view.configure(yscrollcommand=scroll.set)
        view.pack(fill='both',expand=True)
        view.insert('1.0',value)
        view.configure(state='disabled')

    def recheck(self,rid):
        from interface import bar,button
        report=self.cases.recheck(rid)
        page=self.queue_page
        clear(page)
        button(bar(page),'К решению',lambda:self.show_case(rid),True)
        ttk.Label(page,text='Показан пересчёт. Номер и время относятся к первичной проверке.',style='Hint.TLabel').pack(anchor='w')
        ReportWindow(page,report,report.get('thresholds'),self.copy_text,None)

    def issue_case(self,rid,cleaned):
        if not messagebox.askyesno('Получение документа',
            'Сохранить очищенную копию? Проверьте её перед использованием. Оформление может измениться.' if cleaned else
            'Сохранить оригинал с конфиденциальными данными? После выдачи снимок из карантина будет удалён.',
            default='no',parent=self.root):return
        folder=filedialog.askdirectory(parent=self.root,mustexist=True,title='Папка для выдачи')
        if not folder:return
        dest=self.cases.issue(rid,folder,cleaned=cleaned)
        self.show_case(rid)
        messagebox.showinfo('Файл сохранён',str(dest),parent=self.root)

    def report_actions(self,report,path):
        from interface import bar,button
        rid=report['id']
        line=bar(self.report_panel)
        button(line,'Новая проверка',lambda:self.open_page('Новая проверка'))
        if blocked(report):
            try:r=self.cases.row(rid)
            except PermissionError:
                ttk.Label(line,text='Выдача закрыта. Нет активной заявки.',foreground=RED).pack(side='left')
                return
            report['case_title']='Карантин · '+STATES[r['state']]
            report['case_state']=r['state']
            button(line,'Открыть заявку',lambda:self.go_case(rid),True)
            ttk.Label(line,text=STATES[r['state']],foreground=RED if r['state'] in ('WAIT','DENY') else TEAL).pack(side='left')
        else:
            button(line,'Сохранить оригинал…',lambda:self.save_original(report,path))
            text='Оригинал содержит исходные данные.' if report['findings'] else 'Ограничений на сохранение нет.'
            ttk.Label(line,text=text,foreground=AMBER if report['findings'] else TEAL).pack(side='left')

    def save_original(self,report,path):
        rid=report['id']
        r=self.store.report(rid)
        if blocked(r):raise PermissionError('Для выдачи откройте заявку.')
        if r['findings'] and not messagebox.askyesno('Предупреждение',
            'Найдены возможные конфиденциальные данные. Сохранить исходную версию без очистки?',
            default='no',parent=self.root):return
        plain=r['name']=='Введённый текст'
        if plain:raw=self.input.get('1.0','end-1c').encode()
        else:
            if not path or not path.is_file():
                picked=filedialog.askopenfilename(parent=self.root,title='Укажите проверенный файл')
                if not picked:return
                path=Path(picked)
            raw=read_file(path)
        v,cfg=self.store.policy()
        if digest(raw)!=r['sha256'] or v!=r['version_id'] or blocked(inspect(raw,r['name'],v,cfg,plain=plain)):
            raise ValueError('Объект или условия проверки изменились. Выполните проверку заново.')
        folder=filedialog.askdirectory(parent=self.root,mustexist=True,title='Папка для сохранения')
        if not folder:return
        dest=save_verified(folder,r['name'],raw,plain)
        self.store.log_copy(rid,original=True)
        messagebox.showinfo('Сохранено',str(dest),parent=self.root)
