"""LEGGIMI.html del kit di apertura (area in chiaro «KRIPTA» delle chiavette cifrate), in 9 lingue."""
import html

# (titolo, introduzione, [passi Windows], [passi Mac], Linux, avvertenza)
T = {
'it': ('Aprire questa chiavetta su un computer senza Kripta',
       'La parte riservata di questa chiavetta è cifrata con Kripta (formato VeraCrypt). Questa area in chiaro contiene Kripta per aprirla.',
       ['Fai doppio clic su <b>Kripta.exe</b> e consenti le modifiche (servono i diritti di amministratore).',
        'Se Kripta segnala che manca VeraCrypt, premi <b>Installa ora</b>.',
        'Premi <b>Sblocca</b> e inserisci la password: l\'area cifrata compare come nuova unità.',
        'Prima di togliere la chiavetta premi <b>Blocca</b>.'],
       ['Apri <b>Kripta</b> (se macOS lo blocca: clic destro › Apri).',
        'Se Kripta segnala che mancano VeraCrypt o FUSE-T, premi <b>Installa ora</b> e inserisci la password del Mac.',
        'Premi <b>Sblocca</b> e inserisci la password della chiavetta.',
        'Prima di togliere la chiavetta premi <b>Blocca</b>.'],
       'Linux: installa Kripta da <a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> oppure VeraCrypt (Seleziona dispositivo › partizione cifrata › Monta).',
       'Se il computer propone di formattare la chiavetta, rispondi sempre <b>Annulla</b>: formattando perderesti i dati.'),
'en': ('Opening this drive on a computer without Kripta',
       'The private part of this drive is encrypted with Kripta (VeraCrypt format). This unencrypted area contains Kripta to open it.',
       ['Double-click <b>Kripta.exe</b> and allow the changes (administrator rights are required).',
        'If Kripta reports that VeraCrypt is missing, press <b>Install now</b>.',
        'Press <b>Unlock</b> and enter the password: the encrypted area appears as a new drive.',
        'Press <b>Lock</b> before removing the drive.'],
       ['Open <b>Kripta</b> (if macOS blocks it: right-click › Open).',
        'If Kripta reports that VeraCrypt or FUSE-T is missing, press <b>Install now</b> and enter the Mac password.',
        'Press <b>Unlock</b> and enter the drive password.',
        'Press <b>Lock</b> before removing the drive.'],
       'Linux: install Kripta from <a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> or VeraCrypt (Select Device › encrypted partition › Mount).',
       'If the computer offers to format the drive, always answer <b>Cancel</b>: formatting would erase your data.'),
'fr': ('Ouvrir cette clé sur un ordinateur sans Kripta',
       'La partie privée de cette clé est chiffrée avec Kripta (format VeraCrypt). Cette zone non chiffrée contient Kripta pour l\'ouvrir.',
       ['Double-cliquez sur <b>Kripta.exe</b> et autorisez les modifications (droits d\'administrateur nécessaires).',
        'Si Kripta signale que VeraCrypt manque, appuyez sur <b>Installer maintenant</b>.',
        'Appuyez sur <b>Déverrouiller</b> et saisissez le mot de passe : la zone chiffrée apparaît comme une nouvelle unité.',
        'Appuyez sur <b>Verrouiller</b> avant de retirer la clé.'],
       ['Ouvrez <b>Kripta</b> (si macOS le bloque : clic droit › Ouvrir).',
        'Si Kripta signale que VeraCrypt ou FUSE-T manque, appuyez sur <b>Installer maintenant</b> et saisissez le mot de passe du Mac.',
        'Appuyez sur <b>Déverrouiller</b> et saisissez le mot de passe de la clé.',
        'Appuyez sur <b>Verrouiller</b> avant de retirer la clé.'],
       'Linux : installez Kripta depuis <a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> ou VeraCrypt (Sélectionner un périphérique › partition chiffrée › Monter).',
       'Si l\'ordinateur propose de formater la clé, répondez toujours <b>Annuler</b> : le formatage effacerait vos données.'),
'es': ('Abrir esta memoria en un ordenador sin Kripta',
       'La parte privada de esta memoria está cifrada con Kripta (formato VeraCrypt). Esta zona sin cifrar contiene Kripta para abrirla.',
       ['Haz doble clic en <b>Kripta.exe</b> y permite los cambios (se necesitan permisos de administrador).',
        'Si Kripta indica que falta VeraCrypt, pulsa <b>Instalar ahora</b>.',
        'Pulsa <b>Desbloquear</b> e introduce la contraseña: la zona cifrada aparece como una nueva unidad.',
        'Pulsa <b>Bloquear</b> antes de retirar la memoria.'],
       ['Abre <b>Kripta</b> (si macOS lo bloquea: clic derecho › Abrir).',
        'Si Kripta indica que faltan VeraCrypt o FUSE-T, pulsa <b>Instalar ahora</b> e introduce la contraseña del Mac.',
        'Pulsa <b>Desbloquear</b> e introduce la contraseña de la memoria.',
        'Pulsa <b>Bloquear</b> antes de retirar la memoria.'],
       'Linux: instala Kripta desde <a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> o VeraCrypt (Seleccionar dispositivo › partición cifrada › Montar).',
       'Si el ordenador propone formatear la memoria, responde siempre <b>Cancelar</b>: formatear borraría tus datos.'),
'de': ('Diesen Stick auf einem Computer ohne Kripta öffnen',
       'Der private Teil dieses Sticks ist mit Kripta verschlüsselt (VeraCrypt-Format). Dieser unverschlüsselte Bereich enthält Kripta zum Öffnen.',
       ['Doppelklicken Sie auf <b>Kripta.exe</b> und erlauben Sie die Änderungen (Administratorrechte erforderlich).',
        'Meldet Kripta, dass VeraCrypt fehlt, klicken Sie auf <b>Jetzt installieren</b>.',
        'Klicken Sie auf <b>Entsperren</b> und geben Sie das Passwort ein: Der verschlüsselte Bereich erscheint als neues Laufwerk.',
        'Klicken Sie vor dem Abziehen des Sticks auf <b>Sperren</b>.'],
       ['Öffnen Sie <b>Kripta</b> (falls macOS es blockiert: Rechtsklick › Öffnen).',
        'Meldet Kripta, dass VeraCrypt oder FUSE-T fehlt, klicken Sie auf <b>Jetzt installieren</b> und geben Sie das Mac-Passwort ein.',
        'Klicken Sie auf <b>Entsperren</b> und geben Sie das Passwort des Sticks ein.',
        'Klicken Sie vor dem Abziehen des Sticks auf <b>Sperren</b>.'],
       'Linux: Installieren Sie Kripta von <a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> oder VeraCrypt (Datenträger wählen › verschlüsselte Partition › Einbinden).',
       'Bietet der Computer an, den Stick zu formatieren, antworten Sie immer mit <b>Abbrechen</b>: Beim Formatieren gehen Ihre Daten verloren.'),
'ru': ('Как открыть этот накопитель на компьютере без Kripta',
       'Закрытая часть этого накопителя зашифрована Kripta (формат VeraCrypt). В этой незашифрованной области находится Kripta для её открытия.',
       ['Дважды щёлкните <b>Kripta.exe</b> и разрешите изменения (нужны права администратора).',
        'Если Kripta сообщает, что VeraCrypt отсутствует, нажмите <b>Установить сейчас</b>.',
        'Нажмите <b>Разблокировать</b> и введите пароль: зашифрованная область появится как новый диск.',
        'Перед извлечением накопителя нажмите <b>Заблокировать</b>.'],
       ['Откройте <b>Kripta</b> (если macOS блокирует: правый щелчок › Открыть).',
        'Если Kripta сообщает, что отсутствует VeraCrypt или FUSE-T, нажмите <b>Установить сейчас</b> и введите пароль Mac.',
        'Нажмите <b>Разблокировать</b> и введите пароль накопителя.',
        'Перед извлечением накопителя нажмите <b>Заблокировать</b>.'],
       'Linux: установите Kripta с <a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> или VeraCrypt (Выбрать устройство › зашифрованный раздел › Смонтировать).',
       'Если компьютер предлагает отформатировать накопитель, всегда отвечайте <b>Отмена</b>: форматирование удалит ваши данные.'),
'zh': ('在没有 Kripta 的电脑上打开此 U 盘',
       '此 U 盘的私密部分已用 Kripta 加密（VeraCrypt 格式）。此未加密区域包含用于打开它的 Kripta。',
       ['双击 <b>Kripta.exe</b> 并允许更改（需要管理员权限）。',
        '如果 Kripta 提示缺少 VeraCrypt，请点击<b>立即安装</b>。',
        '点击<b>解锁</b>并输入密码：加密区域会显示为新的驱动器。',
        '拔出 U 盘前请点击<b>锁定</b>。'],
       ['打开 <b>Kripta</b>（如果 macOS 阻止：右键 › 打开）。',
        '如果 Kripta 提示缺少 VeraCrypt 或 FUSE-T，请点击<b>立即安装</b>并输入 Mac 密码。',
        '点击<b>解锁</b>并输入 U 盘密码。',
        '拔出 U 盘前请点击<b>锁定</b>。'],
       'Linux：从 <a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> 安装 Kripta，或使用 VeraCrypt（选择设备 › 加密分区 › 加载）。',
       '如果电脑提示格式化 U 盘，请始终选择<b>取消</b>：格式化会清除您的数据。'),
'ja': ('Kripta のないコンピューターでこのドライブを開く',
       'このドライブの非公開部分は Kripta（VeraCrypt 形式）で暗号化されています。この暗号化されていない領域に、開くための Kripta が入っています。',
       ['<b>Kripta.exe</b> をダブルクリックし、変更を許可します（管理者権限が必要です）。',
        'VeraCrypt がないと表示されたら、<b>今すぐインストール</b>を押します。',
        '<b>ロック解除</b>を押してパスワードを入力すると、暗号化領域が新しいドライブとして表示されます。',
        'ドライブを取り外す前に<b>ロック</b>を押します。'],
       ['<b>Kripta</b> を開きます（macOS にブロックされた場合：右クリック › 開く）。',
        'VeraCrypt または FUSE-T がないと表示されたら、<b>今すぐインストール</b>を押して Mac のパスワードを入力します。',
        '<b>ロック解除</b>を押してドライブのパスワードを入力します。',
        'ドライブを取り外す前に<b>ロック</b>を押します。'],
       'Linux：<a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> から Kripta をインストールするか、VeraCrypt を使います（デバイスを選択 › 暗号化パーティション › マウント）。',
       'コンピューターがドライブのフォーマットを提案しても、必ず<b>キャンセル</b>を選んでください：フォーマットするとデータが消えます。'),
'ar': ('فتح هذه الذاكرة على حاسوب لا يحتوي على Kripta',
       'الجزء الخاص من هذه الذاكرة مشفر باستخدام Kripta (بتنسيق VeraCrypt). تحتوي هذه المنطقة غير المشفرة على Kripta لفتحها.',
       ['انقر نقرًا مزدوجًا على <b>Kripta.exe</b> واسمح بالتغييرات (تلزم صلاحيات المسؤول).',
        'إذا أشار Kripta إلى أن VeraCrypt غير موجود، فاضغط <b>تثبيت الآن</b>.',
        'اضغط <b>فتح القفل</b> وأدخل كلمة المرور: تظهر المنطقة المشفرة كوحدة جديدة.',
        'اضغط <b>قفل</b> قبل نزع الذاكرة.'],
       ['افتح <b>Kripta</b> (إذا منعه macOS: انقر بالزر الأيمن › فتح).',
        'إذا أشار Kripta إلى أن VeraCrypt أو FUSE-T غير موجود، فاضغط <b>تثبيت الآن</b> وأدخل كلمة مرور Mac.',
        'اضغط <b>فتح القفل</b> وأدخل كلمة مرور الذاكرة.',
        'اضغط <b>قفل</b> قبل نزع الذاكرة.'],
       'Linux: ثبّت Kripta من <a href="https://kripta.bytenooks.com">kripta.bytenooks.com</a> أو استخدم VeraCrypt (اختيار جهاز › القسم المشفر › تحميل).',
       'إذا عرض الحاسوب تهيئة الذاكرة، فأجب دائمًا <b>إلغاء</b>: التهيئة تمحو بياناتك.'),
}
NAMES = {'it': 'Italiano', 'en': 'English', 'fr': 'Français', 'es': 'Español', 'de': 'Deutsch', 'ru': 'Русский', 'zh': '中文', 'ja': '日本語', 'ar': 'العربية'}


def render():
    nav = ' · '.join(f'<a href="#{c}">{NAMES[c]}</a>' for c in T)
    secs = []
    for c, (title, intro, win, mac, linux, warn) in T.items():
        d = ' dir="rtl"' if c == 'ar' else ''
        li = lambda xs: ''.join(f'<li>{x}</li>' for x in xs)
        secs.append(f'<section id="{c}" lang="{c}"{d}><h2>{html.escape(title)}</h2><p>{html.escape(intro)}</p>'
                    f'<h3>Windows</h3><ol>{li(win)}</ol><h3>Mac</h3><ol>{li(mac)}</ol><p>{linux}</p>'
                    f'<p class="warn">{warn}</p></section>')
    return f'''<!doctype html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kripta</title>
<style>
body{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;max-width:760px;margin:24px auto;padding:0 16px;color:#0d3b4f;line-height:1.5}}
h1{{color:#15898a}} nav{{margin-bottom:12px}} a{{color:#15898a}} section{{border-top:1px solid #d6e4ea;padding-top:8px}}
.warn{{background:#fdf5e6;border:1px solid #f2d9a6;border-radius:8px;padding:8px 12px}}
</style></head><body>
<h1>Kripta</h1><nav>{nav}</nav>
{''.join(secs)}
<script>
(function(){{var l=(navigator.language||'it').slice(0,2),s=document.getElementById(l);if(s&&l!=='it'){{document.body.insertBefore(s,document.querySelector('section'));}}}})();
</script>
</body></html>
'''
