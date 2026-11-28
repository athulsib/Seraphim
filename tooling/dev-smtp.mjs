import { createServer as createHttp } from 'node:http';
import { createServer as createNet } from 'node:net';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const mailbox = join(root, 'build', 'dev-mail.txt');
mkdirSync(dirname(mailbox), { recursive: true });

createNet((socket) => {
  let mode = 'command';
  let buffer = '';
  let data = '';
  const send = (line) => socket.write(`${line}\r\n`);
  send('220 seraphim.local ESMTP');
  socket.on('data', (chunk) => {
    buffer += chunk.toString('utf8');
    for (;;) {
      if (mode === 'data') {
        const end = buffer.indexOf('\r\n.\r\n');
        if (end < 0) return;
        data += buffer.slice(0, end);
        buffer = buffer.slice(end + 5);
        writeFileSync(mailbox, data);
        data = '';
        mode = 'command';
        send('250 queued');
        continue;
      }
      const nl = buffer.indexOf('\r\n');
      if (nl < 0) return;
      const line = buffer.slice(0, nl);
      buffer = buffer.slice(nl + 2);
      const verb = line.split(' ')[0].toUpperCase();
      if (mode === 'auth-user') {
        mode = 'auth-pass';
        send('334 UGFzc3dvcmQ6');
      } else if (mode === 'auth-pass') {
        mode = 'command';
        send('235 ok');
      } else if (verb === 'EHLO' || verb === 'HELO') send('250-seraphim.local\r\n250 AUTH LOGIN PLAIN');
      else if (verb === 'AUTH') {
        if (line.toUpperCase().startsWith('AUTH PLAIN ')) send('235 ok');
        else if (line.toUpperCase() === 'AUTH PLAIN') {
          mode = 'auth-pass';
          send('334 ');
        } else {
          mode = 'auth-user';
          send('334 VXNlcm5hbWU6');
        }
      } else if (verb === 'DATA') {
        mode = 'data';
        send('354 go');
      } else if (verb === 'QUIT') {
        send('221 bye');
        socket.end();
        return;
      } else send('250 ok');
    }
  });
}).listen(2525, '127.0.0.1');

createHttp((request, response) => {
  response.writeHead(204);
  response.end();
}).listen(2526, '127.0.0.1');

console.log('dev mail listening');
