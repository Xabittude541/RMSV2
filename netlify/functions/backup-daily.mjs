import { takeSnapshot } from "../lib/snap.mjs";

// Runs every night on the published (production) deploy.
export default async () => {
  await takeSnapshot("auto-daily");
};

export const config = { schedule: "@daily" };
