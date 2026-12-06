import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** The local suite deploys the test-only MockERC20 from the Foundry build output. */
export default function setup() {
  const foundry = resolve(dirname(fileURLToPath(import.meta.url)), "../../../foundry");
  execFileSync("forge", ["build", "--quiet"], { cwd: foundry, stdio: "inherit" });
}
