// Draws data/stats.json. All text goes in through textContent or setAttribute,
// never innerHTML, so nothing in the file can become markup.
"use strict";

const SVG = "http://www.w3.org/2000/svg";
const byId = (id) => document.getElementById(id);
const count = (value) => (Number.isSafeInteger(value) && value >= 0 ? value : 0);
const format = (value) => count(value).toLocaleString("en");
const dayFormat = new Intl.DateTimeFormat("en", { day: "numeric", month: "short", timeZone: "UTC" });
const day = (iso) => dayFormat.format(new Date(`${iso}T00:00:00Z`));

function html(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children); // strings become text nodes
  return node;
}

function svg(tag, attributes = {}, text) {
  const node = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

// A few round steps that cover the maximum.
function interval(max) {
  const rough = max / 4;
  const power = 10 ** Math.floor(Math.log10(Math.max(rough, 1)));
  return Math.max(1, [1, 2, 5, 10].map((m) => m * power).find((s) => s >= rough));
}

function drawProfile(days) {
  const box = byId("profile");
  const width = box.clientWidth;
  const height = width < 600 ? 240 : 330;
  const left = 34, right = 10, top = 46, base = height - 30;
  const highest = Math.max(...days.map((d) => d.sessions), 1);
  const step = interval(highest);
  const x = (i) => left + (days.length < 2 ? 0.5 : i / (days.length - 1)) * (width - left - right);
  const y = (v) => base - (v / highest) * (base - top);

  const chart = svg("svg", {
    viewBox: `0 0 ${width} ${height}`, height, role: "img", tabindex: "0",
    "aria-label": `Sessions per day from ${day(days[0].date)} to ${day(days.at(-1).date)}. ` +
      `The busiest day had ${format(highest)}. Use the arrow keys to read each day.`,
  });
  const line = days.length < 2
    ? `M${left} ${y(days[0].sessions)}H${width - right}`
    : days.map((d, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(d.sessions).toFixed(1)}`).join("");
  const ground = `${line}L${width - right} ${base}L${left} ${base}Z`;
  const clip = svg("clipPath", { id: "ground-clip" });
  clip.append(svg("path", { d: ground }));
  chart.append(clip, svg("path", { d: ground, class: "ground" }));
  for (let v = step; v <= highest; v += step) {
    chart.append(
      svg("line", { x1: left, x2: width - right, y1: y(v), y2: y(v), class: "contour", "clip-path": "url(#ground-clip)" }),
      svg("text", { x: left - 8, y: y(v) + 5, "text-anchor": "end", class: "soft" }, format(v)),
    );
  }

  const every = Math.max(1, Math.ceil(days.length / (width < 600 ? 4 : 8)));
  for (let i = 0; i < days.length; i += every) {
    const anchor = i === 0 ? "start" : x(i) > width - 45 ? "end" : "middle";
    chart.append(svg("text", { x: x(i), y: height - 6, "text-anchor": anchor, class: "soft" }, day(days[i].date)));
  }

  // Name the summit, like a spot elevation on a map.
  const summit = days.findIndex((d) => d.sessions === highest);
  const side = x(summit) > width * 0.75 ? "end" : x(summit) < width * 0.25 ? "start" : "middle";
  const label = svg("text", { x: x(summit), y: top - 12, "text-anchor": side },
    `${day(days[summit].date)}, ${format(highest)} sessions`);
  chart.append(label);

  const cursor = svg("line", { y1: top, y2: base, class: "cursor", visibility: "hidden" });
  const spot = svg("circle", { r: 5, class: "spot", visibility: "hidden" });
  const readout = html("div", { class: "readout", role: "status", hidden: "" });
  chart.append(cursor, spot);
  let current = summit;

  const show = (i) => {
    current = Math.min(days.length - 1, Math.max(0, i));
    const px = x(current);
    cursor.setAttribute("x1", px);
    cursor.setAttribute("x2", px);
    spot.setAttribute("cx", px);
    spot.setAttribute("cy", y(days[current].sessions));
    cursor.setAttribute("visibility", "visible");
    spot.setAttribute("visibility", "visible");
    label.setAttribute("visibility", "hidden");
    readout.hidden = false;
    readout.textContent = `${day(days[current].date)}, ${format(days[current].sessions)} sessions`;
    readout.style.left = `${Math.min(Math.max(0, px - readout.offsetWidth / 2), width - readout.offsetWidth)}px`;
  };
  const hide = () => {
    cursor.setAttribute("visibility", "hidden");
    spot.setAttribute("visibility", "hidden");
    label.removeAttribute("visibility");
    readout.hidden = true;
  };
  const point = (event) => {
    const px = event.clientX - chart.getBoundingClientRect().left;
    show(Math.round(((px - left) / (width - left - right)) * (days.length - 1)));
  };
  chart.addEventListener("pointermove", point);
  chart.addEventListener("pointerdown", point);
  chart.addEventListener("pointerleave", hide);
  chart.addEventListener("blur", hide);
  chart.addEventListener("keydown", (event) => {
    const move = { ArrowLeft: -1, ArrowRight: 1, Home: -days.length, End: days.length }[event.key];
    if (move === undefined) return;
    event.preventDefault();
    show(current + move);
  });
  box.replaceChildren(chart, readout);
}

function drawDaily(days) {
  const body = html("tbody");
  for (const d of days) body.append(html("tr", {}, html("th", { scope: "row" }, day(d.date)), html("td", {}, format(d.sessions))));
  const head = html("thead", {}, html("tr", {}, html("th", { scope: "col" }, "Day"), html("th", { scope: "col" }, "Sessions")));
  byId("daily").append(head, body);
}

function drawTotals(totals) {
  const labels = {
    sessions: "sessions", sources: "different addresses", failed_logins: "failed logins",
    successful_logins: "successful logins", command_lines: "command lines", detections: "alerts raised",
  };
  for (const [key, label] of Object.entries(labels)) {
    byId("totals").append(html("div", {}, html("dt", {}, label), html("dd", {}, format(totals[key]))));
  }
}

const STAGES = [
  ["Getting in", ["T1110.001", "T1078"]],
  ["Looking around", ["T1082"]],
  ["Bringing tools", ["T1105"]],
  ["Making sure they can return", ["T1098.004", "T1053.003"]],
  ["Putting the machine to work", ["T1496"]],
  ["Covering their tracks", ["T1070.003", "T1685.006"]],
];

function drawRoute(techniques) {
  const found = new Map(techniques.map((t) => [t.id, t]));
  for (const [stage, ids] of STAGES) {
    const list = html("ul");
    let hits = 0;
    for (const id of ids) {
      const technique = found.get(id);
      if (!technique) continue;
      hits += count(technique.count);
      // id comes from the STAGES constant above, never from the data file.
      const link = html("a", { href: `https://attack.mitre.org/techniques/${id.replace(".", "/")}/` }, id);
      list.append(html("li", {}, html("b", {}, format(technique.count)), html("span", {}, String(technique.name), " (", link, ")")));
    }
    const blaze = html("span", { class: hits ? "blaze hit" : "blaze", "aria-hidden": "true" });
    byId("route").append(html("li", {}, blaze, html("h3", {}, stage), list));
  }
}

// Join the blazes with a trail. Runs again when the layout changes.
function drawTrail() {
  const wrap = document.querySelector(".route-wrap");
  const box = wrap.getBoundingClientRect();
  const points = [...wrap.querySelectorAll(".blaze")].map((blaze) => {
    const r = blaze.getBoundingClientRect();
    const stop = blaze.parentElement.getBoundingClientRect().bottom;
    return { x: r.left - box.left + r.width / 2, top: r.top - box.top, bottom: r.bottom - box.top, stop: stop - box.top };
  });
  let d = "";
  for (let i = 1; i < points.length; i += 1) {
    // Go straight down past the text first, then cross in the gap below it.
    const from = points[i - 1], to = points[i], bend = (to.top - from.stop) * 0.75;
    d += `M${from.x} ${from.bottom}V${from.stop}C${from.x} ${from.stop + bend} ${to.x} ${to.top - bend} ${to.x} ${to.top}`;
  }
  wrap.querySelector("svg")?.remove();
  const art = svg("svg", { "aria-hidden": "true" });
  art.append(svg("path", { d }));
  wrap.prepend(art);
}

function drawSign(title, data, name = String) {
  const list = html("ol");
  for (const row of data.top) list.append(html("li", {}, html("span", {}, name(row.name)), html("span", {}, format(row.count))));
  if (count(data.other)) list.append(html("li", { class: "rest" }, html("span", {}, "other"), html("span", {}, format(data.other))));
  byId("signs").append(html("div", { class: "sign" }, html("h3", {}, title), list));
}

function countryName(code) {
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(code);
  } catch {
    return String(code);
  }
}

async function main() {
  const status = byId("status");
  let stats;
  try {
    const response = await fetch("data/stats.json");
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    stats = await response.json();
    if (stats.schema !== 1 || !stats.daily.length) throw new Error("unknown format");
  } catch (error) {
    console.error("stats.json:", error);
    status.textContent = "The statistics did not load. Reload the page to try again.";
    return;
  }
  // Only an explicit false removes the warning.
  byId("sample-banner").hidden = stats.synthetic === false;
  byId("profile-caption").textContent = `Sessions per day, ${day(stats.period.first)} to ${day(stats.period.last)}`;
  byId("stats").hidden = false;
  status.remove();

  drawDaily(stats.daily);
  drawTotals(stats.totals);
  drawRoute(stats.techniques);
  drawSign("Usernames tried", stats.usernames);
  drawSign("Programs run", stats.commands);
  drawSign("Countries by address", stats.countries, countryName);

  let drawnWidth = 0;
  const layout = () => {
    const width = byId("profile").clientWidth;
    if (width === drawnWidth) return;
    drawnWidth = width;
    drawProfile(stats.daily);
    drawTrail();
  };
  layout();
  new ResizeObserver(layout).observe(byId("stats"));
  document.fonts.ready.then(drawTrail);
}

main();
