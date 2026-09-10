import io.joern.dataflowengineoss.language.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.codepropertygraph.generated.nodes.*
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import java.util.Base64


def digJsonEscape(value: String): String =
  value.flatMap {
    case '"'  => "\\\""
    case '\\' => "\\\\"
    case '\b' => "\\b"
    case '\f' => "\\f"
    case '\n' => "\\n"
    case '\r' => "\\r"
    case '\t' => "\\t"
    case ch if ch < ' ' => f"\\u${ch.toInt}%04x"
    case ch => ch.toString
  }


def digQuoted(value: String): String = s"\"${digJsonEscape(value)}\""


def digDecode(value: String): String =
  String(Base64.getDecoder.decode(value), StandardCharsets.UTF_8)


def digRelativeFilename(value: String): String =
  value.replace('\\', '/').stripPrefix("/workspace/").stripPrefix("workspace/")


def digStripSig(fullName: String): String = {
  val idx = fullName.indexOf(':')
  if (idx > 0) fullName.substring(0, idx) else fullName
}


// C++ CPGs often carry both a concrete-signature definition node and an
// ANY-signature declaration node for the same method; call edges frequently
// resolve to the body-less ANY node. Prefer exact matches, then fall back to
// substring matches so agents can pass partially qualified names.
def digResolveMethods(all: List[Method], symbol: String): List[Method] = {
  val exact = all.filter(m => m.fullName == symbol || m.name == symbol)
  if (exact.nonEmpty) return exact
  // Agents naturally write C++ qualified names with "::"; CPG full names
  // use ".". Normalize before substring matching.
  val normalized = symbol.replace("::", ".")
  all.filter(m =>
    m.fullName.contains(symbol) || m.name.contains(symbol) ||
    m.fullName.contains(normalized) || m.name.contains(normalized)
  )
}


def digRow(
  kind: String,
  summary: String,
  path: String,
  startLine: Int,
  endLine: Int,
  symbol: String,
  data: String
): String =
  s"""{"kind":${digQuoted(kind)},"summary":${digQuoted(summary)},"path":${digQuoted(digRelativeFilename(path))},"start_line":$startLine,"end_line":$endLine,"symbol":${digQuoted(symbol)},"data":$data}"""


val digMaxSourceChars = 24000
val digSourceWindowLines = 400
// Built-in dangerous sink list for discover_sinks: memory corruption,
// command execution and path resolution sinks commonly needed in audits.
val digDangerousSinkNames =
  "strcpy|strncpy|strcat|strncat|sprintf|vsprintf|snprintf|vsnprintf|" +
  "gets|scanf|sscanf|fscanf|memcpy|memmove|memset|system|popen|" +
  "execl|execlp|execle|execv|execvp|execve|alloca|realpath|mktemp|tmpnam"


def digFileContentOf(method: Method): String =
  method.file.headOption
    .flatMap(file => Option(file.propertiesMap.get("CONTENT")))
    .map(_.toString)
    .getOrElse("")


def digMethodBody(method: Method, start: Int, end: Int): (String, Boolean) = {
  val content = digFileContentOf(method)
  if (content.nonEmpty && start >= 1 && end >= start) {
    val lines = content.split("\n", -1)
    if (start <= lines.length) {
      val slice = lines.slice(start - 1, end.min(lines.length)).mkString("\n")
      if (slice.length > digMaxSourceChars) (slice.substring(0, digMaxSourceChars), true)
      else (slice, false)
    } else (method.code, false)
  } else (method.code, false)
}


def digFlowRow(
  flow: io.joern.dataflowengineoss.language.Path,
  depth: Int,
  extraData: String = ""
): String = {
  val elements = flow.elements
  val first = elements.head
  val last = elements.last
  val pathText = elements.map(_.code).mkString(" -> ")
  val filename = last.file.name.headOption.getOrElse("<unknown>")
  val line = last.lineNumber.getOrElse(1)
  val data = s"""{"source":${digQuoted(first.code)},"sink":${digQuoted(last.code)},"path":${digQuoted(pathText)},"depth_limit":$depth$extraData}"""
  digRow("data_flow_path", pathText, filename, line, line, last.code, data)
}


def digControlledQuery(
  outFile: String,
  kind: String,
  patternBase64: String,
  pathFilterBase64: String,
  symbolBase64: String,
  direction: String,
  sourcePatternBase64: String,
  sinkPatternBase64: String,
  sourceKindBase64: String,
  sinkKindBase64: String,
  startLineBase64: String,
  endLineBase64: String,
  maxResults: Int,
  maxDepth: Int
): Int = {
  val pattern = digDecode(patternBase64)
  val pathFilter = digDecode(pathFilterBase64)
  val symbol = digDecode(symbolBase64)
  val sourcePattern = digDecode(sourcePatternBase64)
  val sinkPattern = digDecode(sinkPatternBase64)
  val sourceKind = digDecode(sourceKindBase64)
  val sinkKind = digDecode(sinkKindBase64)
  val startLine = digDecode(startLineBase64)
  val endLine = digDecode(endLineBase64)
  val limit = maxResults.max(1).min(10001)
  val depth = maxDepth.max(1).min(20)

  val rows: List[String] = kind match {
    case "find_symbols" =>
      cpg.method
        .name(pattern)
        .filter(method => pathFilter.isEmpty || method.filename.contains(pathFilter))
        .take(limit)
        .map { method =>
          val start = method.lineNumber.getOrElse(1)
          val end = method.lineNumberEnd.getOrElse(start)
          val data = s"""{"name":${digQuoted(method.name)},"full_name":${digQuoted(method.fullName)},"signature":${digQuoted(method.signature)}}"""
          digRow("method", method.fullName, method.filename, start, end, method.fullName, data)
        }
        .toList

    case "read_symbol" =>
      digResolveMethods(cpg.method.l, symbol)
        .take(limit)
        .map { method =>
          val start = method.lineNumber.getOrElse(1)
          val end = method.lineNumberEnd.getOrElse(start)
          val (body, bodyTruncated) = digMethodBody(method, start, end)
          val data = s"""{"name":${digQuoted(method.name)},"full_name":${digQuoted(method.fullName)},"signature":${digQuoted(method.signature)},"code":${digQuoted(body)},"code_truncated":$bodyTruncated}"""
          digRow("source", method.fullName, method.filename, start, end, method.fullName, data)
        }
        .toList

    case "read_source_file" =>
      val wanted = digRelativeFilename(pathFilter)
      val allFiles = cpg.file.l.map(file => (digRelativeFilename(file.name), file))
      val exact = allFiles.filter(_._1 == wanted)
      val matched = if (exact.nonEmpty) exact else allFiles.filter(_._1.endsWith("/" + wanted))
      matched
        .take(limit)
        .map { case (relative, file) =>
          val content = Option(file.propertiesMap.get("CONTENT")).map(_.toString).getOrElse("")
          val lines = content.split("\n", -1)
          val total = lines.length
          val first = (if (startLine.isEmpty) 1 else startLine.toInt).max(1)
          val last =
            if (endLine.nonEmpty) endLine.toInt.min(total)
            else (first + digSourceWindowLines - 1).min(total)
          val window = if (first <= total && last >= first) lines.slice(first - 1, last).mkString("\n") else ""
          val (text, textTruncated) =
            if (window.length > digMaxSourceChars) (window.substring(0, digMaxSourceChars), true)
            else (window, false)
          val nextStart = if (last < total) last + 1 else 0
          val data = s"""{"path":${digQuoted(relative)},"start_line":$first,"end_line":$last,"total_lines":$total,"text":${digQuoted(text)},"text_truncated":$textTruncated,"next_start_line":$nextStart}"""
          digRow("source_file", s"$relative:$first-$last", relative, first.max(1), last.max(first).max(1), "", data)
        }
        .toList

    case "call_graph" =>
      // True N-hop BFS over the call graph. max_depth bounds the number of
      // hops; every emitted edge records the hop at which it was discovered.
      // Cycles are cut by a visited set on method full names.
      val forward = direction == "forward"
      val allMethods: List[Method] = cpg.method.l
      val methodsByFullName: Map[String, List[Method]] = allMethods.groupBy(_.fullName)
      val methodsByStripped: Map[String, List[Method]] = allMethods.groupBy(m => digStripSig(m.fullName))
      val seedMethods = digResolveMethods(allMethods, symbol)
      val seedNames: List[String] =
        if (seedMethods.nonEmpty) seedMethods.map(_.fullName).distinct
        else cpg.call.name(symbol).methodFullName.l.distinct
      val callsByTarget: Map[String, List[Call]] =
        if (forward) Map.empty else cpg.call.l.groupBy(_.methodFullName)
      val callsByStrippedTarget: Map[String, List[Call]] =
        if (forward) Map.empty else cpg.call.l.groupBy(c => digStripSig(c.methodFullName))
      val seenEdges = scala.collection.mutable.LinkedHashSet[(String, String)]()
      val visited = scala.collection.mutable.Set[String](seedNames: _*)
      var frontier: List[String] = seedNames
      val buffer = scala.collection.mutable.ListBuffer[String]()
      var currentDepth = 0
      while (currentDepth < depth && frontier.nonEmpty && buffer.size < limit) {
        currentDepth += 1
        val next = scala.collection.mutable.LinkedHashSet[String]()
        frontier.foreach { current =>
          if (buffer.size < limit) {
            if (forward) {
              // Call edges often point at body-less ANY-signature declaration
              // nodes; expand through the concrete-signature sibling instead.
              val exactMethods = methodsByFullName.getOrElse(current, Nil)
              val exactWithCalls = exactMethods.filter(m => m.call.nonEmpty)
              val looseWithCalls =
                methodsByStripped.getOrElse(digStripSig(current), Nil).filter(m => m.call.nonEmpty)
              val candidates =
                if (exactWithCalls.nonEmpty) exactWithCalls
                else if (looseWithCalls.nonEmpty) looseWithCalls
                else exactMethods
              candidates.foreach { method =>
                method.call.l.foreach { call =>
                  if (buffer.size < limit) {
                    val callee = call.methodFullName
                    if (seenEdges.add((method.fullName, callee))) {
                      val line = call.lineNumber.getOrElse(method.lineNumber.getOrElse(1))
                      val data = s"""{"caller":${digQuoted(method.fullName)},"callee":${digQuoted(callee)},"call_code":${digQuoted(call.code)},"depth":$currentDepth,"depth_limit":$depth}"""
                      buffer += digRow("call_edge", s"${method.fullName} -> $callee", method.filename, line, line, callee, data)
                    }
                    if (!visited.contains(callee) && (methodsByFullName.contains(callee) || methodsByStripped.contains(digStripSig(callee)))) {
                      visited += callee
                      next += callee
                    }
                  }
                }
              }
            } else {
              val exactIncoming = callsByTarget.getOrElse(current, Nil)
              val incoming =
                if (exactIncoming.nonEmpty) exactIncoming
                else callsByStrippedTarget.getOrElse(digStripSig(current), Nil)
              incoming.foreach { call =>
                if (buffer.size < limit) {
                  scala.util.Try(call.method).toOption.foreach { caller =>
                    if (seenEdges.add((caller.fullName, current))) {
                      val line = call.lineNumber.getOrElse(caller.lineNumber.getOrElse(1))
                      val data = s"""{"caller":${digQuoted(caller.fullName)},"callee":${digQuoted(current)},"call_code":${digQuoted(call.code)},"depth":$currentDepth,"depth_limit":$depth}"""
                      buffer += digRow("call_edge", s"${caller.fullName} -> $current", caller.filename, line, line, caller.fullName, data)
                    }
                    if (!visited.contains(caller.fullName)) {
                      visited += caller.fullName
                      next += caller.fullName
                    }
                  }
                }
              }
            }
          }
        }
        frontier = next.toList
      }
      buffer.take(limit).toList

    case "control_flow" =>
      cpg.method
        .filter(method => method.fullName == symbol || method.name == symbol)
        .flatMap { method =>
          method.cfgNode.map { node =>
            val line = node.lineNumber.getOrElse(method.lineNumber.getOrElse(1))
            val data = s"""{"method":${digQuoted(method.fullName)},"node_label":${digQuoted(node.label)},"code":${digQuoted(node.code)}}"""
            digRow("control_flow_node", node.code, method.filename, line, line, method.fullName, data)
          }
        }
        .take(limit)
        .toList

    case "data_flow" =>
      // source_kind/sink_kind = "call" keeps the legacy call-name matching;
      // "method" resolves the pattern as a method symbol: parameters become
      // sources, calls inside the method become sinks.
      val sourceMethods = digResolveMethods(cpg.method.l, sourcePattern)
      val sinkMethods = digResolveMethods(cpg.method.l, sinkPattern)
      val flows =
        if (sourceKind == "method" && sinkKind == "method")
          sinkMethods.call.reachableByFlows(sourceMethods.parameter)
        else if (sourceKind == "method")
          cpg.call.name(sinkPattern).reachableByFlows(sourceMethods.parameter)
        else if (sinkKind == "method")
          sinkMethods.call.reachableByFlows(cpg.call.name(sourcePattern))
        else
          cpg.call.name(sinkPattern).reachableByFlows(cpg.call.name(sourcePattern))
      flows.take(limit).map(flow => digFlowRow(flow, depth)).toList

    case "discover_sinks" =>
      // Given an entry method, enumerate built-in dangerous sinks reachable
      // from its parameters, so the agent does not have to guess sink names.
      val sources = digResolveMethods(cpg.method.l, symbol).parameter
      val sinks = cpg.call.name(digDangerousSinkNames)
      sinks
        .reachableByFlows(sources)
        .take(limit)
        .map(flow => digFlowRow(flow, depth, s""","entry":${digQuoted(symbol)}"""))
        .toList

    case other =>
      throw new IllegalArgumentException(s"unsupported controlled query kind: $other")
  }

  Files.writeString(
    Paths.get(outFile),
    rows.mkString("[", ",", "]"),
    StandardCharsets.UTF_8
  )
  rows.size
}
