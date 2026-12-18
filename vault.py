"""Защита объектов карантина средствами DPAPI текущего пользователя Windows."""
import ctypes as c
from ctypes import wintypes as w
import os

class Blob(c.Structure):
    _fields_=[('size',w.DWORD),('data',c.c_void_p)]

def process(data,protect):
    if os.name!='nt':
        raise ValueError('Для работы с карантином необходима Windows 10 или 11.')
    buf=c.create_string_buffer(data)
    b=Blob(len(data),c.cast(buf,c.c_void_p))
    out=Blob()
    dll=c.WinDLL('crypt32',use_last_error=True)
    fn=dll.CryptProtectData if protect else dll.CryptUnprotectData
    fn.argtypes=[c.POINTER(Blob),c.c_void_p,c.c_void_p,c.c_void_p,c.c_void_p,w.DWORD,c.POINTER(Blob)]
    fn.restype=w.BOOL
    if not fn(c.byref(b),None,None,None,None,1,c.byref(out)):
        raise ValueError('Снимок недоступен. Проверьте профиль Windows и целостность базы.')
    try:return c.string_at(out.data,out.size)
    finally:
        c.memset(out.data,0,out.size)
        c.windll.kernel32.LocalFree(c.c_void_p(out.data))

class Vault:
    def lock(self,data):return process(data,True)
    def unlock(self,data):return process(data,False)
