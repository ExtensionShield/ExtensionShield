/**
 * The checkout that published copy and the decision rules are read from:
 * CONTENT_REPO if set, else this repository.
 */
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ownRepo = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

export const contentRepo = () => (process.env.CONTENT_REPO ? resolve(process.env.CONTENT_REPO) : ownRepo);
