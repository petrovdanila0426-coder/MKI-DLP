"""Ф7. Выбор рекомендуемого действия по политике и статусу."""

def recommend(mode, status, findings, encrypted, score=None):
    if encrypted:
        return 'BLOCK','Обнаружено шифрование'
    highest = max((x['score'] for x in findings), default=0)
    if status!='INSPECTED':return 'BLOCK','Неполная проверка'
    highest=max(highest,score or 0)
    if highest>=60:
        return 'BLOCK','Тяжёлые последствия раскрытия'
    if any(x.get('review') for x in findings):
        return 'ALERT','Требуется очистка. Есть спорные совпадения.'
    if highest >= 30:
        return 'ALERT', 'Требуется очистка'
    return 'ALLOW', 'Низкая тяжесть раскрытия'
