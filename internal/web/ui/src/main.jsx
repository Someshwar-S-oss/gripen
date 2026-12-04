import { render } from "preact";
import "./app.css";
import { App } from "./app.jsx";
import { start } from "./router.js";

render(<App />, document.getElementById("app"));
start();
