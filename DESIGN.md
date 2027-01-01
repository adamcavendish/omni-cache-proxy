# Console design

The main workspace is a searchable inventory with a persistent inspector on wide screens and a focused detail view on small screens. A horizontal navigation bar separates cache browsing, client configuration and operations. Keep language, theme and sign-in controls in the header. Place reload beside the page title. Reserve page-wide notices for conditions such as draining, storage degradation and failed requests. Signing out restores the live read-only view.

Follow the system appearance by default and remember explicit light and dark preferences. Use cool neutral surfaces with clear borders, high-contrast text, indigo selections and distinct status colors in both themes. A segmented occupancy strip shows the four charge categories with exact labels. Use a compact system sans face and tabular digits, monospace only for identifiers, code and measurements.

The [Omni Cache Proxy mark](apps/admin/public/logo.svg) combines a package-shaped O, an opening that forms a C, and a folded arrow for forwarding. Use the same SVG in the README, console and browser tab. Keep the opening transparent. In the console, pair the mark with the full product name and give the adjacent image an empty alt attribute.

Keep the native controls keyboard accessible. Preserve selection on locale changes. Make partial, empty and failed states explicit. Client setup lists configured clients and presents the full, copyable route address separately from the command or file and its verification step. Show a route selector only when there is a choice or a stale link needs correction. Show maintenance actions only with the required permission.
