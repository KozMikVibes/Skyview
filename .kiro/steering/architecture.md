# Architecture Steering: Skyview

## High-Level Architecture
The application follows a layered architecture:

1. Integrations Layer
   - OpenCTI client
   - XSOAR client
   - future external sources

2. Services Layer
   - normalization
   - aggregation
   - metrics
   - scoring
   - coverage calculations
   - hunt recommendation logic

3. Presentation Layer
   - Streamlit pages
   - reusable chart/table/filter components

## Repository Structure
```text
app/
  main.py
  pages/
  components/
  utils/

integrations/
services/
tests/
data/