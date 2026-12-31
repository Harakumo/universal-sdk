import { Stamp } from "./Stamp.js";

export default function App() {
  return (
    <main>
      <h1>Project B: metrics</h1>
      <Stamp label="last refresh" date={new Date()} />
    </main>
  );
}
