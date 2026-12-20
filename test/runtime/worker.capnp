using Workerd = import "/workerd/workerd.capnp";

const tests :Workerd.Config = (
  services = [
    (name = "unsane", worker = (
      compatibilityDate = "2026-12-01",
      modules = [(name = "smoke.mjs", esModule = embed "smoke.mjs")],
    )),
    (name = "internet", network = (allow = [])),
  ],
);
