# Adding a new protocol to shadowline

shadowline's protocol support is defined in one place:
`src/shadowline/scanner/protocols.py`.

## Steps

1. Open `src/shadowline/scanner/protocols.py` and add an entry to `PROTOCOL_PORTS`:

   ```python
   PROTOCOL_PORTS: dict[str, list[int]] = {
       "mqtt": [1883, 8883],
       "modbus": [502],
       "bacnet": [47808],
       "dnp3": [20000],  # your new protocol
   }
   ```

2. Add a test in `tests/test_protocols.py`:

   ```python
   def test_protocol_for_dnp3_port():
       assert protocol_for_port(20000) == "dnp3"
   ```

3. Run `pytest tests/test_protocols.py -v` and confirm it passes.

4. That's it. The new protocol is now:
   - usable in `targets.yaml` under `scan.protocols: [dnp3]`
   - picked up by `ShodanClient.query_host()` when it appears in a Shodan response
   - eligible for `new_protocol` drift detection in `baseline/diff.py` with no further
     changes, since the diff engine reasons about protocol names generically rather than
     hardcoding the three built-in protocols

## Notes on port ambiguity

If a protocol commonly shares a port with another service (uncommon for the industrial
protocols shadowline targets, but possible), prefer being conservative — only add ports
that are a strong signal for that specific protocol, since a false `new_protocol` finding
is noisy for anyone relying on shadowline's alerts.
