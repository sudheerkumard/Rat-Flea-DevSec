<%@ taglib prefix="s" uri="/struts-tags" %>
<%-- Original test sample for the Struts page rules. --%>
<!-- ruleid: ratflea.struts.output-escaping-off -->
<s:property value="comment" escapeHtml="false"/>
<!-- ok: ratflea.struts.output-escaping-off -->
<s:property value="comment"/>
<!-- ruleid: ratflea.struts.expression-in-tag-attribute -->
<s:textfield name="x" value="%{#parameters.q[0]}"/>
<!-- ok: ratflea.struts.expression-in-tag-attribute -->
<s:textfield name="y" value="%{user.name}"/>
