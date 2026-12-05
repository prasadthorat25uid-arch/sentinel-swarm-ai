import streamlit as st
import pandas as pd
from sentinel.engine import run_assessment, load_config
from sentinel.scope import ScopeError

st.set_page_config(page_title="Sentinel Swarm AI", page_icon="🛡️", layout="wide")
st.title("🛡️ Sentinel Swarm AI")
st.caption("12-agent authorized cyber-range assessment | Windows 11")

with st.expander("Scope and safety rules", expanded=True):
    st.warning("Only assess systems you own or have explicit permission to test. Targets must be allowlisted in config.json. This tool performs bounded, non-destructive checks.")
    st.code("Allowed hosts: " + ", ".join(load_config().get("allowed_hosts", [])))

target = st.text_input("Lab target origin", "http://127.0.0.1:3000",
                       help="Example: http://127.0.0.1:3000")
if st.button("Run authorized assessment", type="primary"):
    try:
        with st.spinner("12 agents are assessing the allowlisted lab target..."):
            report = run_assessment(target)
        st.success(f"Assessment completed: {report['agents_completed']} agents.")
        c1, c2 = st.columns(2)
        c1.metric("Agents completed", report["agents_completed"])
        c2.metric("Findings", len(report["findings"]))
        if report["findings"]:
            st.dataframe(pd.DataFrame(report["findings"]), use_container_width=True)
        else:
            st.info("No findings were identified by these basic checks.")
        st.subheader("Agent activity")
        for item in report["agent_results"]:
            with st.expander(item["agent"] + " — " + item["status"]):
                for note in item.get("notes", []):
                    st.write("• " + note)
        st.success("JSON report saved to: " + report["report_path"])
        st.download_button("Download JSON report", data=__import__("json").dumps(report, indent=2),
                           file_name="sentinel_swarm_report.json", mime="application/json")
    except ScopeError as e:
        st.error(f"Scope blocked: {e}")
    except Exception as e:
        st.error(f"Assessment failed safely: {type(e).__name__}: {e}")

st.divider()
st.caption("This is a starter framework, not a substitute for a professional penetration test. Findings may be incomplete or false positives.")
