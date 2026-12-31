"""Minimal disposable SMTP sink for the isolated browser test stack."""
import asyncio, pathlib, uuid

async def smtp(reader, writer):
    recipients=[]
    async def send(message):
        writer.write((message+'\r\n').encode()); await writer.drain()
    await send('220 local-test ESMTP')
    while line:=await reader.readline():
        text=line.decode(errors='replace').strip()
        verb=text.split(' ',1)[0].upper()
        if verb in ('EHLO','HELO'):
            await send('250-local-test'); await send('250-8BITMIME'); await send('250 SIZE 10485760')
        elif verb in ('MAIL','RSET','NOOP'):
            if verb in ('MAIL','RSET'): recipients=[]
            await send('250 OK')
        elif verb=='RCPT':
            recipients.append(text); await send('250 OK')
        elif verb=='DATA':
            await send('354 End with a single dot')
            content=[]
            while data:=await reader.readline():
                if data in (b'.\r\n',b'.\n'): break
                content.append(data[1:] if data.startswith(b'..') else data)
            target = pathlib.Path('/mail', uuid.uuid4().hex + '.eml')
            temporary = target.with_suffix('.tmp')
            temporary.write_bytes(b''.join(content))
            temporary.rename(target)
            await send('250 OK')
        elif verb=='QUIT':
            await send('221 Bye'); break
        else: await send('250 OK')
    writer.close(); await writer.wait_closed()

async def main():
    server=await asyncio.start_server(smtp,'0.0.0.0',1025)
    async with server: await server.serve_forever()
asyncio.run(main())
