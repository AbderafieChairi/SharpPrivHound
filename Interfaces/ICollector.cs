using SharpPrivHound.Utils;

namespace SharpPrivHound.Interfaces
{
    public interface ICollector
    {
        string Name { get; }
        void Execute(GraphBuilder graph);
    }
}
