import re
import base64
from email import message_from_bytes
from email.header import decode_header
from dotenv import load_dotenv

from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
SCOPES = ['https://mail.google.com/']

# Diccionarios de señales de spam (definidos a nivel global)
DOMINIOS_SUSPECHOSOS = {
    'tempmail.com', 'throwaway.com', '10minutemail.com',
    'guerrillamail.com', 'mailinator.com', 'yopmail.com'
}

EXTENSIONES_PELIGROSAS = {'.exe', '.scr', '.bat', '.cmd', '.com', '.pif'}

PALABRAS_CLAVE_SPAM = {
    'gana', 'ganar', 'gratis', 'oferta', 'urgente', '!',
    'millones', 'descuento', 'compra', 'pronto', 'ahora'
}

BLACKLIST_FILE = 'blacklist_dominios.txt'


def cargar_blacklist():
    # Carga los dominios que el usuario ha marcado como spam
    try:
        with open(BLACKLIST_FILE, 'r', encoding='utf-8') as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


def guardar_blacklist(blacklist):
    # Guarda la lista negra en un archivo de texto
    with open(BLACKLIST_FILE, 'w', encoding='utf-8') as f:
        for dominio in sorted(blacklist):
            f.write(dominio + '\n')


def dominio_desde_from_header(from_header):
    # Extrae el dominio del encabezado 'From'
    if '<' in from_header and '>' in from_header:
        return from_header.split('<')[1].split('>')[0].split('@')[1].lower()
    return from_header.split()[-1].lower()


def agregar_a_blacklist(dominio):
    # Marca un dominio como spam y lo guarda
    blacklist = cargar_blacklist()
    if dominio not in blacklist:
        blacklist.add(dominio)
        guardar_blacklist(blacklist)
        return True
    return False


def quitar_de_blacklist(dominio):
    # Remueve un dominio de la lista negra
    blacklist = cargar_blacklist()
    if dominio in blacklist:
        blacklist.discard(dominio)
        guardar_blacklist(blacklist)
        return True
    return False


def load_credentials():
    # Carga el flujo desde el archivo JSON de credenciales de Google
    flow = InstalledAppFlow.from_client_secrets_file(
        'credentials.json',
        scopes=SCOPES
    )
    # Abre el navegador local para realizar el proceso de autenticación
    return flow.run_local_server(port=0)


def get_messages(service, max_results=50):
    # Obtiene la lista de mensajes no leídos
    results = service.users().messages().list(
        userId='me',
        q='is:unread',
        maxResults=max_results
    ).execute()
    return results.get('messages', [])


def decode_subject(email_msg):
    # Decodificación segura de la cabecera del Asunto (Subject)
    raw_subject = email_msg.get('Subject', '')
    subject = ""
    for part, encoding in decode_header(raw_subject):
        if isinstance(part, bytes):
            subject += part.decode(encoding or 'utf-8', errors='ignore')
        else:
            subject += part
    return subject


def get_filenames(email_msg):
    # Buscar adjuntos o nombres de archivo
    filenames = []
    for part in email_msg.walk():
        if part.is_multipart():
            continue
        
        filename = part.get_filename()
        if filename:
            filenames.append(filename)
    return filenames


def decode_message(service, message):
    # Pide el formato RAW para decodificarlo con la librería estándar 'email'
    msg = service.users().messages().get(
        userId='me', id=message['id'], format='raw'
    ).execute()

    # La API de Gmail devuelve 'raw' en base64url
    raw_data = msg.get('raw', '')
    decoded_bytes = base64.urlsafe_b64decode(raw_data)

    # Convierte los bytes en un objeto Message de Python
    email_msg = message_from_bytes(decoded_bytes)
    from_header = email_msg.get('From', 'Desconocido')
    sender = email_msg.get('Sender', '')
    to_header = email_msg.get('To', '')
    date_header = email_msg.get('Date', '')

    return (
        decode_subject(email_msg),
        get_filenames(email_msg),
        from_header,
        sender,
        to_header,
        date_header
    )


def evaluar_spam(subject, from_header, filenames):
    score = 0
    detalles = []

    # 1. Analizar el dominio del remitente
    if '<' in from_header and '>' in from_header:
        dominio = from_header.split('<')[1].split('>')[0].split('@')[1]
    else:
        dominio = from_header.split()[-1]

    # ✅ Verificar si el dominio está en la lista negra persistente
    if dominio.lower() in cargar_blacklist():
        score += 40
        detalles.append(f'Dominio en lista negra: {dominio}')

    # 2. Analizar el asunto
    subject_upper = subject.upper()
    if '!' in subject_upper or '¡' in subject_upper:
        score += 20
        detalles.append('Asunto con signos de exclamación')
    if any(palabra in subject_upper for palabra in PALABRAS_CLAVE_SPAM):
        score += 15
        detalles.append('Palabras clave promocionales')

    # 3. Analizar adjuntos
    adjuntos_peligrosos = [f for f in filenames
                          if f.lower().endswith(tuple(EXTENSIONES_PELIGROSAS))]
    if adjuntos_peligrosos:
        score += 30
        detalles.append(f'Adjuntos peligrosos: {adjuntos_peligrosos}')

    return score, detalles


if __name__ == '__main__':
    load_dotenv()
    creds = load_credentials()

    # Construimos el servicio una sola vez
    service = build('gmail', 'v1', credentials=creds)

    blacklist = cargar_blacklist()
    print(f'✅ Lista negra cargada: {len(blacklist)} dominios')
    print()

    messages = get_messages(service)
    dominios_encontrados = set()
    for msg in messages:
        subject, filenames, from_header, sender, to_header, date_header = decode_message(service, msg)
        dominio = dominio_desde_from_header(from_header)
        dominios_encontrados.add(dominio)

        # Evaluar si es spam
        score, detalles = evaluar_spam(subject, from_header, filenames)
        veredicto = '🚨 SPAM' if score >= 50 else ('⚠️ Sospechoso' if score >= 30 else '✅ Normal')
        en_blacklist = '🖤 EN LISTA NEGRA' if dominio in blacklist else ''

        print(f'Asunto: {subject}')
        print(f'Remitente: {from_header} ({dominio})')
        print(f'Fecha: {date_header}')
        print(f'Adjuntos: {filenames}')
        print(f'Score de spam: {score}/100 → {veredicto} {en_blacklist}')
        if detalles:
            print(f'Detalles: {", ".join(detalles)}')
        print('-' * 40)

    # ============================================
    # 🎛️ SECCIÓN DE GESTIÓN DE LISTA NEGRA
    # ============================================
    print('\n' + '=' * 50)
    print('📋 GESTIÓN DE LISTA NEGRA DE DOMINIOS')
    print('=' * 50)
    print('\nDomenios en la lista negra actual:')
    if blacklist:
        for i, dominio in enumerate(sorted(blacklist), 1):
            print(f'  {i}. {dominio}')
    else:
        print('  (vacía)')
    print('\nDomenios únicos encontrados en correos no leídos:')
    dominios_encontrados = sorted(dominios_encontrados)
    for i, dominio in enumerate(dominios_encontrados, len(blacklist) + 1):
        print(f'  {i}. {dominio}')
    print('\nInstrucciones:')
    print('  1. Ingresa el número del dominio que quieres MARCAR como spam')
    print('  2. Ingresa el número para REMOVER de la lista')
    print('  3. Ingresa "0" o "q" para salir')

    while True:
        try:
            opcion = input('\nSelecciona una opción: ')
        except (KeyboardInterrupt, EOFError):
            print('\nSaliendo...')
            break

        if opcion.strip().lower() in {'0', 'q', ' salir', ''}:
            print('Hasta luego!')
            break

        try:
            numero = int(opcion)
        except ValueError:
            print('⚠️  Entrada inválida. Ingresa un número.')
            continue

        # Mapear el número a un dominio (ya sea de blacklist o de encontrados)
        indice = numero - 1
        if 1 <= numero <= len(blacklist):
            dominio_seleccionado = blacklist[indice]
            action = 'quitar'
        elif len(blacklist) + 1 <= numero <= len(blacklist) + len(dominios_encontrados):
            idx_encontrados = numero - len(blacklist) - 1
            dominio_seleccionado = dominios_encontrados[idx_encontrados]
            action = 'agregar'
        else:
            print('⚠️  Opción fuera de rango.')
            continue

        if action == 'agregar':
            if agregar_a_blacklist(dominio_seleccionado):
                print(f'✅ {dominio_seleccionado} marcado como SPAM y guardado en la lista negra.')
            else:
                print(f'⚠️  {dominio_seleccionado} ya está en la lista negra.')
        elif action == 'quitar':
            if quitar_de_blacklist(dominio_seleccionado):
                print(f'✅ {dominio_seleccionado} removido de la lista negra.')
            else:
                print(f'⚠️  {dominio_seleccionado} no está en la lista negra.')
