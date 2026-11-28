import { register } from 'node:module';

if (!process.env.SERAPHIM_WRAP_KEY || process.env.SERAPHIM_WRAP_KEY.length < 32) {
  process.env.SERAPHIM_WRAP_KEY = 'seraphim-conformance-wrap-key-32';
}

register('./ts-resolve.mjs', import.meta.url);
