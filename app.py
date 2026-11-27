import os
from flask import Flask, request
import html
import requests
from datetime import datetime, timezone
import whois
def check(A):
    lines = []
    A=A.replace("https://", "")
    A=A.replace("http://", "")
    A=A.split("/")[0]
    parts=A.split(".")
    A=(".".join(parts[-2:]))
    trusted=["kaspi.kz", "halykbank.kz", "egov.kz", "gov.kz", "kolesa.kz", "krisha.kz", "technodom.kz", "beeline.kz", "kcell.kz", "tele2.kz"]
    scam=["fake-kaspi-bonus.kz"]
    lines.append("Вы хотите проверить : " + A)
    try:
        data = whois.whois(A)
        created = data.creation_date
    except:
        created = None
    if isinstance(created, list):
        created=created[0]
    if A in scam:
        risk=100
        lines.append("Сайт в списке мошеннических!")
    elif A in trusted:
        risk=10
        lines.append("Сайт из списка проверенных")
        elif created is None:
        if A.endswith(".kz"):
            risk=50
            lines.append("Для сайтов .kz дату узнать не удаётся, оценка неточная")
        else:
            risk=70
            lines.append("Не удалось узнать дату создания сайта. Будьте осторожны!")
    else:
        lines.append(created.strftime("%d/%m/%Y"))
        now = datetime.now().date()  
        age = now-created.date()
        lines.append("Сайту " + str(age.days) + " дней")
        if age.days < 30:
            risk=80
            lines.append("Осторожно, сайт очень молодой!")
        elif age.days < 180:
            risk=50
            lines.append("Cайт не очень безопасный, возможен риск попасться на злоумышлиников")
        else:
            risk=10
            lines.append("Сaйт существует давно")
    brands=["kaspi","halyk","egov","jusan"]
    for word in brands:
        if word in A and A not in trusted:
            risk = risk + 30
            lines.append("Осторожно, в названии есть слово " + word)
    key = os.environ.get("SAFE_KEY", "") 
    if key == "":
        f = open("C:/Users/user/Documents/ключ.txt")
        key = f.read().strip()
        f.close()
    form = {"client": {"clientId": "proverka", "clientVersion": "1.0"},
        "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],"platformTypes": ["ANY_PLATFORM"],"threatEntryTypes": ["URL"],"threatEntries": [{"url":"http://" + A}]}}
    address = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + key
    google_ok = True
    try:
        answer = requests.post(address, json=form)
        result = answer.json()
    except:
        google_ok = False
        result = {}
        if "error" in result:
            google_ok = False
    if "matches" in result:
        risk = 100
        lines.append("Google считает этот сайт опасным!")
    if risk > 100:
        risk = 100
    if google_ok == False:
        lines.append("Проверка Google не удалась, оценка может быть неточной")
    if google_ok == True and "matches" not in result:
        lines.append("База Google: сайт не найден в списках опасных")
    lines.append("оценка риска " + str(risk) + " из 100")
    if risk >= 70:
        lines.append("Итог: высокий риск, не доверяйте этому сайту")
    elif risk >= 40:
        lines.append("Итог: средний риск, проверьте сайт внимательно")
    else:
        lines.append("Итог: низкий риск, но это не гарантия безопасности")
    return lines
app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def home():
    result = ""
    if request.method == "POST":
        link = request.form["link"]
        for line in check(link):
            result = result + html.escape(line) + "<br>"
    return """
    <h1>Проверка сайта</h1>
    <p>Это оценка риска, а не окончательный вывод. Ни одна проверка не даёт полной гарантии.</p>
    <form method="post">
        <input name="link" placeholder="Вставьте ссылку">
        <button>Проверить</button>
    </form>
    """ + result
if __name__ == "__main__":
    app.run()




