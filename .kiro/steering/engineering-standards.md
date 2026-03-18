
---

# 3. `.kiro/steering/engineering-standards.md`

```md
# Engineering Standards Steering

## Language and Tooling
- Python 3.11+ preferred
- Streamlit for UI
- pandas for tabular transformations
- requests for API interactions
- tenacity for retries
- pydantic for structured validation where useful

## Coding Standards
- Use clear, descriptive names.
- Favor small, composable functions.
- Prefer explicit transformations over clever one-liners.
- Add type hints throughout.
- Keep functions focused on one responsibility.
- Use docstrings for non-obvious functions and service logic.

## File Responsibilities
- `integrations/`: external system clients only
- `services/`: business logic, metrics, normalization, aggregation
- `app/pages/`: Streamlit page composition only
- `app/components/`: reusable UI fragments and visualization helpers
- `tests/`: unit tests for service and normalization logic

## Error Handling
- Fail explicitly and visibly.
- Never swallow exceptions silently.
- User-facing pages should show meaningful error or empty-state messages.
- Integration methods should raise structured errors or return clearly handled fallbacks.

## Testing Standards
At minimum, tests should cover:
- normalization functions
- aggregation logic
- metric calculations
- MITRE coverage status logic
- hunt prioritization logic

## Maintainability Rules
- Avoid copy-paste service logic across pages.
- If logic is used in more than one place, promote it into a service/helper.
- Avoid embedding schema assumptions in charts.
- Centralize expected columns and transformations.

## Performance Standards
- Use Streamlit cache for data pulls and expensive transformations.
- Avoid repeated API calls inside the same page render path.
- Avoid quadratic transformations when simple aggregations will do.