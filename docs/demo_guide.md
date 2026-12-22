# Demonstration guide

1. Start all processes using scripts/run_demo.ps1.
2. Open Command Center. Inspect seeded service status and the recent originating-AS incident.
3. Open BGP Monitor and RPKI Security to examine invalid-origin evidence and observed peer route state.
4. Open Network Graph and choose a node. Inspect inferred prefix-to-service relationships.
5. In Incident Investigation select an incident, inspect contributing points, add a note, acknowledge and resolve it.
6. Open Incident Replay, select Unexpected BGP origin change, start at 10x speed. The worker advances the synthetic clock independently. Inspect final classification and switch to replay scope.
7. Reports displays scoped export options and evaluation metrics after generating results.

