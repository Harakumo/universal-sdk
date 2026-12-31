import { useState } from "react";
import { Badge } from "./Badge.js";

export default function App() {
  const [count, setCount] = useState(0);
  return (
    <main>
      <h1>Project A</h1>
      <button onClick={() => setCount((c) => c + 1)}>Add</button>
      <Badge label="clicks" count={count} />
    </main>
  );
}
