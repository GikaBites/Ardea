# Live demo

The web console with sample alerts, as plain web pages. It opens at once: no server, no database, no sign-in. The pages come from the real console, so the demo always looks like the product.

- `build.py` starts the console in demo mode, saves every page and every answer its scripts ask for.
- `assets/demo.js` plays those answers back in the browser, moves the sample dates to today and lets one new alert arrive.
- `assets/tour.js` is the 1-minute tour: open `index.html?tour=1`.

## Build it

You need Python 3.13 or newer and an empty PostgreSQL database.

```bash
docker run -d --name ardea-demo-db -p 127.0.0.1:5455:5432 -e POSTGRES_USER=ardea -e POSTGRES_PASSWORD=demo postgres:16
pip install -r publisher/requirements.txt
sleep 5 && docker exec -i ardea-demo-db psql -q -U ardea < db/init.sql

POSTGRES_HOST=127.0.0.1 POSTGRES_PORT=5455 POSTGRES_USER=ardea POSTGRES_PASSWORD=demo POSTGRES_DB=ardea \
  python3 live-demo/build.py --out live-demo/dist

docker rm -f ardea-demo-db
```

To look at it: `python3 -m http.server -d live-demo/dist 8000`, then open http://localhost:8000.

Copy `live-demo/dist` to any folder of any web host. Build it again after a change to the console: everything in it is generated.
