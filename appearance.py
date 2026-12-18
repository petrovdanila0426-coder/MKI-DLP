"""Общий стиль рабочих окон. Размер кегля задаётся в пунктах с учётом масштаба Windows."""
import tkinter as tk
from tkinter import ttk, font

from report_view import INK, NAVY, TEAL, MINT, WHITE, LINE, MUTED, BG, BLUE, PALE, screen_scale, fit_window


def configure(root):
    style = ttk.Style(root)
    style.theme_use('clam')
    scale = screen_scale(root)
    normal = ('Segoe UI', 12)
    strong = ('Segoe UI', 12, 'bold')
    for name in ('TkDefaultFont', 'TkTextFont', 'TkMenuFont', 'TkHeadingFont'):
        font.nametofont(name, root=root).configure(family='Segoe UI', size=12)
    root.option_add('*TCombobox*Listbox.font', normal)
    root.option_add('*TCombobox.font',normal)
    root.option_add('*TEntry.font',normal)
    root.configure(background=BG)
    style.configure('.', background=BG, foreground=INK, font=normal)
    style.configure('TFrame', background=BG)
    style.configure('Panel.TFrame', background=WHITE)
    style.configure('Nav.TFrame', background=NAVY)
    style.configure('TLabel', font=normal, background=BG, foreground=INK)
    for name, fg, bg, size, weight in [
        ('Title', INK, BG, 17, 'bold'), ('Hint', MUTED, BG, 11, 'normal'),
        ('Logo', WHITE, NAVY, 17, 'bold'), ('Account', '#D6EBF0', NAVY, 12, 'normal'),
        ('Field', INK, WHITE, 12, 'normal'), ('CardTitle', INK, WHITE, 18, 'bold'),
        ('Kicker', TEAL, WHITE, 11, 'bold'), ('Help', MUTED, WHITE, 11, 'normal')]:
        style.configure(name+'.TLabel', foreground=fg, background=bg, font=('Segoe UI', size, weight))
    for variant, fg, bg, hover, border in [
        ('TButton', INK, WHITE, '#E7EFF3', '#C7D6E0'),
        ('Primary.TButton', WHITE, BLUE, '#1945A2', BLUE),
        ('Danger.TButton', WHITE, '#AF2949', '#8A1D38', '#AF2949'),
        ('Soft.TButton', BLUE, PALE, '#DCE9FF', '#CFDFFA'),
        ('Link.TButton', BLUE, WHITE, PALE, WHITE),
        ('Exit.TButton', WHITE, '#24395A', '#304D77', '#3E5472')]:
        style.configure(variant, foreground=fg, background=bg, font=strong if variant=='Primary.TButton' else normal,
                        bordercolor=border, lightcolor=bg, darkcolor=bg, relief='flat', anchor='center',
                        padding=(int(13*scale), int(7*scale)), width=0, focusthickness=1)
        style.map(variant, background=[('disabled', '#DFE7EC'), ('pressed', hover), ('active', hover)],
                  foreground=[('disabled', '#5D7080')], bordercolor=[('focus', '#376DCD'), ('active', hover)],
                  lightcolor=[('active', hover)], darkcolor=[('active', hover)])
    style.configure('TCheckbutton',font=normal,background=BG,foreground=INK,padding=3)
    style.map('TCheckbutton',foreground=[('selected',BLUE)],background=[('active',PALE)])
    style.configure('Source.TRadiobutton',font=strong,background=WHITE,foreground=MUTED,padding=(14,8),relief='flat')
    style.layout('Source.TRadiobutton',style.layout('TButton'))
    style.configure('Source.TRadiobutton',bordercolor=LINE,relief='flat',width=0,anchor='center')
    style.map('Source.TRadiobutton',background=[('selected',BLUE),('active',PALE)],foreground=[('selected',WHITE),('active',BLUE)],
              lightcolor=[('selected',BLUE),('active',PALE)],darkcolor=[('selected',BLUE),('active',PALE)])
    style.configure('TNotebook', borderwidth=0, background=BG, tabmargins=0)
    style.configure('TNotebook.Tab', padding=(int(16*scale), int(9*scale)), font=strong,
                    foreground=MUTED, background=BG, borderwidth=0, focuscolor=TEAL)
    style.map('TNotebook.Tab', foreground=[('selected', WHITE), ('active', TEAL)],
              background=[('selected', TEAL), ('active', MINT)],
              lightcolor=[('selected', TEAL)], darkcolor=[('selected', TEAL)])
    for name in ('TEntry', 'TCombobox'):
        style.configure(name, padding=(8, 7), fieldbackground=WHITE, foreground=INK,
                        bordercolor='#B7C9D6', lightcolor=WHITE, darkcolor=WHITE, arrowsize=16)
        style.map(name, fieldbackground=[('readonly', WHITE)], bordercolor=[('focus', TEAL)],
                  foreground=[('readonly', INK)])
    style.configure('Treeview', background=WHITE, foreground=INK, fieldbackground=WHITE, bordercolor=LINE,
                    rowheight=round(41*scale), font=normal)
    style.map('Treeview', background=[('selected', '#D8E8FF')], foreground=[('selected', '#123C81')])
    style.configure('Treeview.Heading', background='#E6EDF7', foreground=INK, font=strong,
                    borderwidth=0, padding=(7, 9), relief='flat')
    style.configure('TRadiobutton', background=BG, foreground=INK, font=strong, padding=4)
    style.map('TRadiobutton', foreground=[('selected', TEAL)], background=[('active', MINT)])
    style.configure('TScrollbar', arrowsize=16, background='#C1D1DC', troughcolor=BG)
    fit_window(root, 1370, 900)
    root.minsize(min(round(1020*scale), root.winfo_screenwidth()-60),
                 min(round(610*scale), root.winfo_screenheight()-115))


def banner(parent, role, login, callback):
    top = ttk.Frame(parent, style='Nav.TFrame', padding=(22, 12))
    top.pack(fill='x')
    ttk.Label(top, text='МКИ-DLP', style='Logo.TLabel').pack(side='left')
    logout = ttk.Button(top, text='Выйти', style='Exit.TButton', command=callback)
    logout.pack(side='right')
    ttk.Label(top, text=role+'   /   '+login, style='Account.TLabel').pack(side='right', padx=18)
    return logout


def section(panel, title, hint=''):
    ttk.Label(panel, text=title, style='Title.TLabel').pack(anchor='w', pady=(0, 3))
    if hint:
        label = ttk.Label(panel, text=hint, style='Hint.TLabel', wraplength=800)
        label.pack(fill='x', pady=(0, 9))
        label.bind('<Configure>', lambda e: label.configure(wraplength=max(200, e.width-3)))
