using System.Collections.Generic;

namespace SharpPrivHound.Utils
{
    public static class EvidenceProperties
    {
        public static Dictionary<string, object> Create(
            bool readable,
            bool enabled,
            bool writable,
            bool executable,
            bool runtimeStateUnknown)
        {
            return new Dictionary<string, object>
            {
                { "readable", readable },
                { "enabled", enabled },
                { "writable", writable },
                { "executable", executable },
                { "runtime_state_unknown", runtimeStateUnknown }
            };
        }

        public static void Add(
            IDictionary<string, object> properties,
            bool readable,
            bool enabled,
            bool writable,
            bool executable,
            bool runtimeStateUnknown)
        {
            properties["readable"] = readable;
            properties["enabled"] = enabled;
            properties["writable"] = writable;
            properties["executable"] = executable;
            properties["runtime_state_unknown"] = runtimeStateUnknown;
        }
    }
}
