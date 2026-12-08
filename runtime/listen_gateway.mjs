// Operator entry point for the loopback-only gateway. There is no ticket minting endpoint.
import { once } from 'node:events';
import { NotificationGateway, listenLocalGateway } from './gateway.mjs';
import { readGatewayConfig, readText } from './gateway_config.mjs';

async function main(configPath) {
  const config = readGatewayConfig(configPath);
  const { port, manifestPath } = config;
  const envelope = JSON.parse(readText(manifestPath(), 8 * 1024 * 1024));

  const gateway = new NotificationGateway({ ...config, envelope });
  try {
    const server = await listenLocalGateway(gateway, port);
    const stop = () => server.close();
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
    try {
      process.stdout.write(`AI-Defender listening on 127.0.0.1:${server.address().port}\n`);
      await once(server, 'close');
    } finally {
      process.off('SIGINT', stop);
      process.off('SIGTERM', stop);
    }
  } finally {
    gateway.close();
  }
}

try {
  if (process.argv.length !== 3) throw new Error('One config argument required');
  await main(process.argv[2]);
} catch {
  process.stderr.write('AI-Defender: gateway configuration or startup failed.\n');
  process.exitCode = 2;
}
