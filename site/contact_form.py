# -*- coding: utf-8 -*-
"""Sezione «Contatti» dei siti bytenooks (stesso modulo per tutte le app).

contact_section(app, lang) → HTML della sezione: modulo che invia a /api/contact (vedi
functions/api/contact.js) e link mailto con l'oggetto già impostato a «[app] - ».
Lo stile è nelle regole .cf-* del CSS di ogni sito; lo script è contact.js.
"""
from html import escape as e
from urllib.parse import quote

MAIL = 'contatti@bytenooks.com'

T = {
 'it': dict(nav='Contatti', h='Contatti', p='Domande, problemi o idee su {app}? Scrivi qui: ti rispondo all’indirizzo che indichi.',
   email='La tua e-mail', email_hint='Serve solo per risponderti: non viene salvata sul sito.', topic='Argomento', choose='Scegli un argomento…',
   topics=['Domanda generale', 'Installazione', 'Segnalazione di un errore', 'Proposta di una nuova funzione', 'Traduzioni', 'Privacy e dati personali'], other_opt='Altro',
   other='Specifica l’argomento', subject='Oggetto', subject_ph='In breve, di cosa si tratta', message='Messaggio',
   file='Allegato (facoltativo)', file_hint='Immagine, PDF, testo, XML o zip, al massimo 3 MB.',
   privacy='Il messaggio arriva per e-mail tramite il servizio Resend e non viene salvato sul sito. Nessun cookie.',
   send='Invia il messaggio', sending='Invio in corso…', ok='Messaggio inviato, grazie! Ti risponderò all’indirizzo indicato.',
   err='Invio non riuscito. Riprova più tardi o scrivi a {mail}.', err_fields='Compila tutti i campi obbligatori con un indirizzo e-mail valido.',
   err_file='Allegato non valido: immagine, PDF, testo, XML o zip, al massimo 3 MB.', alt='Preferisci il tuo programma di posta? Scrivi a {mail}.', req='obbligatorio'),
 'en': dict(nav='Contact', h='Contact', p='Questions, problems or ideas about {app}? Write here and I will reply to the address you give.',
   email='Your email', email_hint='Used only to reply to you: it is not stored on the site.', topic='Topic', choose='Choose a topic…',
   topics=['General question', 'Installation', 'Bug report', 'Feature request', 'Translations', 'Privacy and personal data'], other_opt='Other',
   other='Specify the topic', subject='Subject', subject_ph='Briefly, what is it about', message='Message',
   file='Attachment (optional)', file_hint='Image, PDF, text, XML or zip, up to 3 MB.',
   privacy='Your message is delivered by email through the Resend service and is not stored on the site. No cookies.',
   send='Send message', sending='Sending…', ok='Message sent, thank you! I will reply to the address you gave.',
   err='Sending failed. Try again later or write to {mail}.', err_fields='Fill in all required fields with a valid email address.',
   err_file='Invalid attachment: image, PDF, text, XML or zip, up to 3 MB.', alt='Prefer your own email app? Write to {mail}.', req='required'),
 'de': dict(nav='Kontakt', h='Kontakt', p='Fragen, Probleme oder Ideen zu {app}? Schreib hier, ich antworte an die angegebene Adresse.',
   email='Deine E-Mail', email_hint='Nur für die Antwort: Sie wird nicht auf der Website gespeichert.', topic='Thema', choose='Thema wählen…',
   topics=['Allgemeine Frage', 'Installation', 'Fehlermeldung', 'Vorschlag für eine neue Funktion', 'Übersetzungen', 'Datenschutz und personenbezogene Daten'], other_opt='Sonstiges',
   other='Thema angeben', subject='Betreff', subject_ph='Kurz: worum geht es', message='Nachricht',
   file='Anhang (optional)', file_hint='Bild, PDF, Text, XML oder ZIP, höchstens 3 MB.',
   privacy='Die Nachricht wird per E-Mail über den Dienst Resend zugestellt und nicht auf der Website gespeichert. Keine Cookies.',
   send='Nachricht senden', sending='Wird gesendet…', ok='Nachricht gesendet, danke! Ich antworte an die angegebene Adresse.',
   err='Senden fehlgeschlagen. Versuch es später erneut oder schreib an {mail}.', err_fields='Fülle alle Pflichtfelder mit einer gültigen E-Mail-Adresse aus.',
   err_file='Ungültiger Anhang: Bild, PDF, Text, XML oder ZIP, höchstens 3 MB.', alt='Lieber mit deinem E-Mail-Programm? Schreib an {mail}.', req='Pflichtfeld'),
 'es': dict(nav='Contacto', h='Contacto', p='¿Preguntas, problemas o ideas sobre {app}? Escribe aquí y te responderé a la dirección que indiques.',
   email='Tu correo', email_hint='Solo sirve para responderte: no se guarda en el sitio.', topic='Tema', choose='Elige un tema…',
   topics=['Pregunta general', 'Instalación', 'Informe de un error', 'Propuesta de una nueva función', 'Traducciones', 'Privacidad y datos personales'], other_opt='Otro',
   other='Indica el tema', subject='Asunto', subject_ph='En pocas palabras, de qué se trata', message='Mensaje',
   file='Adjunto (opcional)', file_hint='Imagen, PDF, texto, XML o zip, máximo 3 MB.',
   privacy='El mensaje se entrega por correo a través del servicio Resend y no se guarda en el sitio. Sin cookies.',
   send='Enviar mensaje', sending='Enviando…', ok='¡Mensaje enviado, gracias! Te responderé a la dirección indicada.',
   err='No se pudo enviar. Inténtalo más tarde o escribe a {mail}.', err_fields='Rellena todos los campos obligatorios con un correo válido.',
   err_file='Adjunto no válido: imagen, PDF, texto, XML o zip, máximo 3 MB.', alt='¿Prefieres tu programa de correo? Escribe a {mail}.', req='obligatorio'),
 'fr': dict(nav='Contact', h='Contact', p='Des questions, des problèmes ou des idées sur {app} ? Écrivez ici : je répondrai à l’adresse indiquée.',
   email='Votre e-mail', email_hint='Il sert uniquement à vous répondre : il n’est pas enregistré sur le site.', topic='Sujet', choose='Choisissez un sujet…',
   topics=['Question générale', 'Installation', 'Signalement d’un bug', 'Proposition de nouvelle fonction', 'Traductions', 'Confidentialité et données personnelles'], other_opt='Autre',
   other='Précisez le sujet', subject='Objet', subject_ph='En bref, de quoi s’agit-il', message='Message',
   file='Pièce jointe (facultative)', file_hint='Image, PDF, texte, XML ou zip, 3 Mo maximum.',
   privacy='Le message est envoyé par e-mail via le service Resend et n’est pas enregistré sur le site. Aucun cookie.',
   send='Envoyer le message', sending='Envoi en cours…', ok='Message envoyé, merci ! Je répondrai à l’adresse indiquée.',
   err='Échec de l’envoi. Réessayez plus tard ou écrivez à {mail}.', err_fields='Remplissez tous les champs obligatoires avec une adresse e-mail valide.',
   err_file='Pièce jointe non valide : image, PDF, texte, XML ou zip, 3 Mo maximum.', alt='Vous préférez votre logiciel de messagerie ? Écrivez à {mail}.', req='obligatoire'),
 'ru': dict(nav='Контакты', h='Контакты', p='Вопросы, проблемы или идеи о {app}? Напишите здесь — я отвечу на указанный адрес.',
   email='Ваш e-mail', email_hint='Нужен только для ответа и не сохраняется на сайте.', topic='Тема', choose='Выберите тему…',
   topics=['Общий вопрос', 'Установка', 'Сообщение об ошибке', 'Предложение новой функции', 'Переводы', 'Конфиденциальность и персональные данные'], other_opt='Другое',
   other='Укажите тему', subject='Заголовок', subject_ph='Коротко, о чём речь', message='Сообщение',
   file='Вложение (необязательно)', file_hint='Изображение, PDF, текст, XML или zip, не более 3 МБ.',
   privacy='Сообщение отправляется по электронной почте через сервис Resend и не сохраняется на сайте. Без cookie.',
   send='Отправить', sending='Отправка…', ok='Сообщение отправлено, спасибо! Я отвечу на указанный адрес.',
   err='Не удалось отправить. Попробуйте позже или напишите на {mail}.', err_fields='Заполните все обязательные поля и укажите правильный e-mail.',
   err_file='Недопустимое вложение: изображение, PDF, текст, XML или zip, не более 3 МБ.', alt='Удобнее своя почтовая программа? Пишите на {mail}.', req='обязательно'),
 'zh': dict(nav='联系', h='联系我们', p='关于 {app} 有疑问、问题或想法？请在此留言，我会回复到你填写的地址。',
   email='你的电子邮件', email_hint='仅用于回复你，不会保存在网站上。', topic='主题', choose='请选择主题…',
   topics=['一般问题', '安装', '错误报告', '新功能建议', '翻译', '隐私与个人数据'], other_opt='其他',
   other='请说明主题', subject='标题', subject_ph='简要说明是什么事', message='留言',
   file='附件（可选）', file_hint='图片、PDF、文本、XML 或 zip，最大 3 MB。',
   privacy='留言通过 Resend 服务以电子邮件发送，不会保存在网站上。不使用 Cookie。',
   send='发送', sending='正在发送…', ok='已发送，谢谢！我会回复到你填写的地址。',
   err='发送失败。请稍后重试，或写信至 {mail}。', err_fields='请填写所有必填项，并输入有效的电子邮件地址。',
   err_file='附件无效：仅限图片、PDF、文本、XML 或 zip，最大 3 MB。', alt='更习惯用自己的邮件程序？请写信至 {mail}。', req='必填'),
 'ja': dict(nav='お問い合わせ', h='お問い合わせ', p='{app} についての質問・問題・アイデアはこちらへ。ご入力のアドレスに返信します。',
   email='メールアドレス', email_hint='返信にのみ使用し、サイトには保存しません。', topic='内容', choose='内容を選択…',
   topics=['一般的な質問', 'インストール', '不具合の報告', '新機能の提案', '翻訳', 'プライバシーと個人データ'], other_opt='その他',
   other='内容を入力', subject='件名', subject_ph='用件を簡潔に', message='メッセージ',
   file='添付ファイル（任意）', file_hint='画像・PDF・テキスト・XML・zip、最大 3 MB。',
   privacy='メッセージは Resend サービス経由でメール送信され、サイトには保存されません。Cookie は使用しません。',
   send='送信する', sending='送信中…', ok='送信しました。ありがとうございます。ご入力のアドレスに返信します。',
   err='送信できませんでした。後でもう一度試すか、{mail} までご連絡ください。', err_fields='必須項目をすべて入力し、正しいメールアドレスを指定してください。',
   err_file='添付ファイルが無効です：画像・PDF・テキスト・XML・zip、最大 3 MB。', alt='お使いのメールソフトからでも、{mail} までどうぞ。', req='必須'),
 'ar': dict(nav='اتصل بنا', h='اتصل بنا', p='لديك أسئلة أو مشكلات أو أفكار حول {app}؟ اكتب هنا وسأرد على العنوان الذي تحدده.',
   email='بريدك الإلكتروني', email_hint='يُستخدم فقط للرد عليك ولا يُحفظ على الموقع.', topic='الموضوع', choose='اختر موضوعًا…',
   topics=['سؤال عام', 'التثبيت', 'الإبلاغ عن خطأ', 'اقتراح ميزة جديدة', 'الترجمات', 'الخصوصية والبيانات الشخصية'], other_opt='أخرى',
   other='حدّد الموضوع', subject='العنوان', subject_ph='باختصار، ما الأمر', message='الرسالة',
   file='مرفق (اختياري)', file_hint='صورة أو PDF أو نص أو XML أو zip، بحد أقصى 3 ميغابايت.',
   privacy='تُرسل الرسالة بالبريد الإلكتروني عبر خدمة Resend ولا تُحفظ على الموقع. لا ملفات تعريف ارتباط.',
   send='إرسال الرسالة', sending='جارٍ الإرسال…', ok='تم إرسال الرسالة، شكرًا! سأرد على العنوان الذي حددته.',
   err='تعذّر الإرسال. حاول لاحقًا أو اكتب إلى {mail}.', err_fields='املأ جميع الحقول المطلوبة بعنوان بريد إلكتروني صالح.',
   err_file='مرفق غير صالح: صورة أو PDF أو نص أو XML أو zip، بحد أقصى 3 ميغابايت.', alt='تفضّل برنامج البريد الخاص بك؟ اكتب إلى {mail}.', req='مطلوب'),
}
TOPIC_KEYS = ['question', 'install', 'bug', 'feature', 'translation', 'privacy']


def mailto(app, addr=MAIL):
    return f'mailto:{addr}?subject={quote(f"[{app}] - ")}'


def mail_link(app, addr=MAIL):
    return f'<a href="{mailto(app, addr)}">{addr}</a>'


def form_html(app, lang, extra_fields='', script_src=None):
    t = T[lang]
    link = mail_link(app)
    req = f'<span class="cf-req" title="{e(t["req"])}" aria-hidden="true">*</span>'
    opts = ''.join(f'<option value="{k}">{e(v)}</option>' for k, v in zip(TOPIC_KEYS, t['topics']))
    data = ' '.join(f'data-{k}="{e(v)}"' for k, v in [
        ('sending', t['sending']), ('ok', t['ok']), ('err', t['err'].format(mail=link)),
        ('err-fields', t['err_fields']), ('err-file', t['err_file'])])
    return f'''<form class="cf" id="contact-form" novalidate {data}>
      {extra_fields}<label class="cf-field"><span>{e(t["email"])} {req}</span>
        <input type="email" name="email" required maxlength="200" autocomplete="email" inputmode="email">
        <small>{e(t["email_hint"])}</small></label>
      <label class="cf-field"><span>{e(t["topic"])} {req}</span>
        <select name="topic" required><option value="">{e(t["choose"])}</option>{opts}<option value="other">{e(t["other_opt"])}</option></select></label>
      <label class="cf-field" data-other hidden><span>{e(t["other"])} {req}</span>
        <input type="text" name="other" maxlength="120"></label>
      <label class="cf-field"><span>{e(t["subject"])} {req}</span>
        <input type="text" name="subject" required maxlength="160" placeholder="{e(t["subject_ph"])}"></label>
      <label class="cf-field"><span>{e(t["message"])} {req}</span>
        <textarea name="message" required rows="7" maxlength="20000"></textarea></label>
      <label class="cf-field"><span>{e(t["file"])}</span>
        <input type="file" name="file" accept=".jpg,.jpeg,.png,.gif,.webp,.pdf,.txt,.log,.xml,.zip">
        <small>{e(t["file_hint"])}</small></label>
      <label class="cf-hp" aria-hidden="true">Website <input type="text" name="website" tabindex="-1" autocomplete="off"></label>
      <p class="cf-note">{e(t["privacy"])}</p>
      <p class="cf-actions"><button type="submit" class="cf-btn">{e(t["send"])}</button> <span class="cf-status" role="status" aria-live="polite"></span></p>
    </form>
    <p class="cf-alt">{t["alt"].format(mail=link)}</p>'''


def contact_section(app, lang, section_id='contatti', wrap_class='wrap', title_tag='h2'):
    t = T[lang]
    return f'''<section id="{section_id}" class="cf-section"><div class="{wrap_class}">
    <{title_tag}>{e(t["h"])}</{title_tag}>
    <p class="cf-lead">{e(t["p"].format(app=app))}</p>
    {form_html(app, lang)}
  </div></section>'''


CSS = '''
/* modulo contatti (uguale su tutti i siti bytenooks; colori dalle variabili --cf-*) */
.cf-section { padding-bottom: 56px; }
.cf-lead { color: var(--cf-muted); max-width: 680px; }
.cf { max-width: 680px; display: grid; gap: 16px; margin-top: 20px; }
.cf-field { display: grid; gap: 6px; font-weight: 600; }
.cf-field small { font-weight: 400; color: var(--cf-muted); }
.cf-field input, .cf-field select, .cf-field textarea { font: inherit; font-weight: 400; color: var(--cf-text); background: var(--cf-input); border: 1px solid var(--cf-border); border-radius: 10px; padding: 10px 12px; width: 100%; }
.cf-field input[type=file] { padding: 8px; }
.cf-field textarea { resize: vertical; min-height: 140px; }
.cf-field input:focus, .cf-field select:focus, .cf-field textarea:focus { outline: 2px solid var(--cf-accent); outline-offset: 1px; }
.cf-field[hidden] { display: none; }
.cf-req { color: var(--cf-accent); }
.cf-hp { position: absolute; left: -9999px; width: 1px; height: 1px; overflow: hidden; }
.cf-note, .cf-alt { color: var(--cf-muted); font-size: .92em; margin: 0; }
.cf-alt { margin-top: 18px; }
.cf-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 14px; margin: 0; }
.cf-btn { font: inherit; font-weight: 700; cursor: pointer; border: 0; border-radius: 10px; padding: 11px 22px; background: var(--cf-accent); color: var(--cf-on-accent); }
.cf-btn:disabled { opacity: .6; cursor: wait; }
.cf-status.ok { color: var(--cf-ok); }
.cf-status.err { color: var(--cf-err); }
'''
