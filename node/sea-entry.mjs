import { fail, run } from './cli.mjs';

// A Node single executable embeds exactly one CommonJS script. This entry is that
// script: it starts the relay directly, with no module-path detection involved.
run().catch(fail);
