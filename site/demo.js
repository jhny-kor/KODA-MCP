"use strict";

const language = document.querySelector("#language");
const choices = document.querySelectorAll(".switch button");
const copy = document.querySelector("#copy");
const notice = document.querySelector("#notice");
const guide = document.querySelector("#guide");
const words = Array.from(document.querySelectorAll("[data-ko]"), element => ({
  element, english: Array.from(element.childNodes)
}));
let korean = false;

function setLanguage(ko) {
  korean = ko;
  document.documentElement.lang = ko ? "ko" : "en";
  language.textContent = ko ? "English" : "한국어";
  language.lang = ko ? "en" : "ko";
  for (const {element, english} of words) {
    if (ko) element.textContent = element.dataset.ko;
    else element.replaceChildren(...english);
  }
  document.title = document.querySelector("h1").textContent + " · KODA Security MCP";
  guide.href = "https://github.com/jhny-kor/KODA-MCP" + (ko ? "/blob/main/README.ko.md" : "#quick-start");
  copy.title = ko ? "명령어 복사" : "Copy command";
  notice.textContent = "";
}

language.addEventListener("click", () => setLanguage(!korean));
setLanguage(location.hash === "#ko" || (!location.hash && navigator.language.startsWith("ko")));

choices.forEach((button, index) => button.addEventListener("click", () => {
  const after = index === 1;
  for (const choice of choices) choice.setAttribute("aria-pressed", String(choice === button));
  document.querySelector(".diff").classList.toggle("changed", after);
  document.querySelector(".before").hidden = after;
  document.querySelector(".after").hidden = !after;
  document.querySelector("#value").textContent = after ? "False" : "True";
}));

copy.addEventListener("click", async () => {
  const command = copy.querySelector("code");
  try {
    await navigator.clipboard.writeText(command.textContent);
    notice.textContent = korean ? "복사했습니다" : "Copied";
  } catch {
    const range = document.createRange();
    range.selectNodeContents(command);
    window.getSelection().removeAllRanges();
    window.getSelection().addRange(range);
    notice.textContent = korean ? "선택한 명령을 복사하세요" : "Copy the selected command";
  }
});
