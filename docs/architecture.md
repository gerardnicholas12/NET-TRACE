# System architecture

The worker is independent of HTTP requests and Streamlit reruns. It persists normalized observations, runs deterministic detection/correlation and advances replay virtual clocks. The API accesses scoped data through SQLAlchemy. UI calls REST with a bearer token. Graph construction combines peer route state, service configuration, last DNS observations, cloud resources and open incidents. Graph snapshots capture replay boundaries for comparison.

Demo fixtures are immutable inputs. Historical replay identifiers partition every observation table. Live state uses its own catalog; no fixture events enter live data. SQLite uses WAL and foreign key enforcement. Deployment uses one worker and one API process; replicas require an external coordination strategy.

See the README for the flow diagram. Main modules are collectors, detection, correlation, graph, replay, evaluation, API and dashboard.

